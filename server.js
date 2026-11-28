require("dotenv").config();
const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const multer = require("multer");
const cloudinary = require("cloudinary").v2;
const path = require("path");

const app = express();
app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
app.use(cors({ origin: process.env.FRONTEND_URL ? [process.env.FRONTEND_URL] : true }));
app.use(express.json({ limit: "2mb" }));
app.use(express.static(path.join(__dirname, "public")));

cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET
});

const userSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true, maxlength: 50 },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  password: { type: String, required: true },
  avatar: { type: String, default: "" },
  subscribers: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }]
}, { timestamps: true });

const videoSchema = new mongoose.Schema({
  title: { type: String, required: true, trim: true, maxlength: 120 },
  description: { type: String, default: "", maxlength: 5000 },
  videoUrl: { type: String, required: true },
  thumbnailUrl: { type: String, default: "" },
  cloudinaryPublicId: { type: String, default: "" },
  duration: { type: Number, default: 0 },
  kind: { type: String, enum: ["video", "short"], default: "video" },
  creator: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  likes: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }],
  views: { type: Number, default: 0 }
}, { timestamps: true });

const commentSchema = new mongoose.Schema({
  video: { type: mongoose.Schema.Types.ObjectId, ref: "Video", required: true },
  user: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  text: { type: String, required: true, trim: true, maxlength: 1000 }
}, { timestamps: true });

const User = mongoose.model("User", userSchema);
const Video = mongoose.model("Video", videoSchema);
const Comment = mongoose.model("Comment", commentSchema);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 200 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (file.mimetype && file.mimetype.startsWith("video/")) cb(null, true);
    else cb(new Error("Please select a video file."));
  }
});

function auth(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!token) return res.status(401).json({ error: "Please log in first." });
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.userId = payload.id;
    next();
  } catch {
    return res.status(401).json({ error: "Session expired. Please log in again." });
  }
}
function publicUser(u) {
  return { _id: u._id, name: u.name, avatar: u.avatar, subscribersCount: (u.subscribers || []).length };
}
function videoView(v, currentUserId) {
  const obj = v.toObject ? v.toObject() : v;
  return {
    ...obj,
    creator: obj.creator ? publicUser(obj.creator) : null,
    likesCount: (obj.likes || []).length,
    liked: currentUserId ? (obj.likes || []).some(x => String(x) === String(currentUserId)) : false
  };
}

app.get("/api/health", (req, res) => res.json({ ok: true, service: "Vistora API" }));

app.post("/api/auth/register", async (req, res) => {
  try {
    const { name, email, password } = req.body || {};
    if (!name || !email || !password || password.length < 8)
      return res.status(400).json({ error: "Name, valid email and password (at least 8 characters) are required." });
    const exists = await User.findOne({ email: String(email).toLowerCase().trim() });
    if (exists) return res.status(409).json({ error: "An account with this email already exists." });
    const hash = await bcrypt.hash(password, 12);
    const user = await User.create({ name, email, password: hash });
    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: "30d" });
    res.status(201).json({ token, user: publicUser(user) });
  } catch (e) { res.status(500).json({ error: "Could not create account." }); }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body || {};
    const user = await User.findOne({ email: String(email || "").toLowerCase().trim() });
    if (!user || !await bcrypt.compare(password || "", user.password))
      return res.status(401).json({ error: "Incorrect email or password." });
    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: "30d" });
    res.json({ token, user: publicUser(user) });
  } catch { res.status(500).json({ error: "Login failed." }); }
});

app.get("/api/me", auth, async (req, res) => {
  const user = await User.findById(req.userId);
  if (!user) return res.status(404).json({ error: "Account not found." });
  res.json({ user: publicUser(user) });
});

app.get("/api/videos", async (req, res) => {
  try {
    const kind = ["video", "short"].includes(req.query.kind) ? req.query.kind : null;
    const filter = kind ? { kind } : {};
    if (req.query.q) filter.title = { $regex: String(req.query.q).slice(0, 80), $options: "i" };
    const videos = await Video.find(filter).populate("creator", "name avatar subscribers").sort({ createdAt: -1 }).limit(60);
    const uid = req.headers.authorization ? (() => { try { return jwt.verify(req.headers.authorization.replace(/^Bearer\s+/i, ""), process.env.JWT_SECRET).id; } catch { return null; } })() : null;
    res.json({ videos: videos.map(v => videoView(v, uid)) });
  } catch { res.status(500).json({ error: "Could not load videos." }); }
});

app.post("/api/videos", auth, upload.single("video"), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: "Choose a video file first." });
    if (!process.env.CLOUDINARY_CLOUD_NAME || !process.env.CLOUDINARY_API_KEY || !process.env.CLOUDINARY_API_SECRET)
      return res.status(503).json({ error: "Video storage is not configured. Add Cloudinary credentials to environment variables." });
    const title = String(req.body.title || "").trim();
    if (!title) return res.status(400).json({ error: "Video title is required." });
    const kind = req.body.kind === "short" ? "short" : "video";
    const result = await new Promise((resolve, reject) => {
      const stream = cloudinary.uploader.upload_stream({
        resource_type: "video", folder: "vistora/videos",
        chunk_size: 6000000, timeout: 120000
      }, (error, result) => error ? reject(error) : resolve(result));
      stream.end(req.file.buffer);
    });
    const video = await Video.create({
      title, description: String(req.body.description || "").slice(0, 5000),
      videoUrl: result.secure_url, thumbnailUrl: result.secure_url.replace(/\.[^/.]+$/, ".jpg"),
      cloudinaryPublicId: result.public_id, duration: result.duration || 0, kind, creator: req.userId
    });
    await video.populate("creator", "name avatar subscribers");
    res.status(201).json({ video: videoView(video, req.userId) });
  } catch (e) { res.status(500).json({ error: e.message || "Video upload failed. Try a smaller file or retry." }); }
});

app.get("/api/videos/:id", async (req, res) => {
  try {
    const v = await Video.findById(req.params.id).populate("creator", "name avatar subscribers");
    if (!v) return res.status(404).json({ error: "Video not found." });
    v.views += 1; await v.save();
    let uid = null;
    try { uid = jwt.verify((req.headers.authorization || "").replace(/^Bearer\s+/i, ""), process.env.JWT_SECRET).id; } catch {}
    res.json({ video: videoView(v, uid) });
  } catch { res.status(400).json({ error: "Invalid video ID." }); }
});

app.post("/api/videos/:id/like", auth, async (req, res) => {
  try {
    const v = await Video.findById(req.params.id);
    if (!v) return res.status(404).json({ error: "Video not found." });
    const index = v.likes.findIndex(x => String(x) === req.userId);
    if (index >= 0) v.likes.splice(index, 1); else v.likes.push(req.userId);
    await v.save();
    res.json({ liked: index < 0, likesCount: v.likes.length });
  } catch { res.status(400).json({ error: "Could not update like." }); }
});

app.get("/api/videos/:id/comments", async (req, res) => {
  try {
    const comments = await Comment.find({ video: req.params.id }).populate("user", "name avatar").sort({ createdAt: -1 }).limit(100);
    res.json({ comments });
  } catch { res.status(400).json({ error: "Could not load comments." }); }
});
app.post("/api/videos/:id/comments", auth, async (req, res) => {
  try {
    const text = String(req.body.text || "").trim();
    if (!text) return res.status(400).json({ error: "Write a comment first." });
    const comment = await Comment.create({ video: req.params.id, user: req.userId, text });
    await comment.populate("user", "name avatar");
    res.status(201).json({ comment });
  } catch { res.status(400).json({ error: "Could not post comment." }); }
});

app.post("/api/users/:id/subscribe", auth, async (req, res) => {
  try {
    if (String(req.params.id) === req.userId) return res.status(400).json({ error: "You cannot subscribe to yourself." });
    const creator = await User.findById(req.params.id);
    if (!creator) return res.status(404).json({ error: "Creator not found." });
    const index = creator.subscribers.findIndex(x => String(x) === req.userId);
    if (index >= 0) creator.subscribers.splice(index, 1); else creator.subscribers.push(req.userId);
    await creator.save();
    res.json({ subscribed: index < 0, subscribersCount: creator.subscribers.length });
  } catch { res.status(400).json({ error: "Could not update subscription." }); }
});

app.get("/api/users/:id/videos", async (req, res) => {
  try {
    const videos = await Video.find({ creator: req.params.id }).populate("creator", "name avatar subscribers").sort({ createdAt: -1 }).limit(60);
    res.json({ videos: videos.map(v => videoView(v, null)) });
  } catch { res.status(400).json({ error: "Could not load channel." }); }
});

app.get("*", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));
app.use((err, req, res, next) => res.status(err instanceof multer.MulterError ? 400 : 500).json({ error: err.message || "Server error." }));

const PORT = process.env.PORT || 5000;
mongoose.connect(process.env.MONGODB_URI)
  .then(() => app.listen(PORT, "0.0.0.0", () => console.log(`Vistora API running on ${PORT}`)))
  .catch(err => { console.error("MongoDB connection failed:", err.message); process.exit(1); });
