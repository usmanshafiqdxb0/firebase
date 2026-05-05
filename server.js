const express = require("express");
const admin = require("firebase-admin");
const cors = require("cors");

const app = express();
app.use(cors());
app.use(express.json());

// Initialize Firebase Admin using environment variable
const serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
admin.initializeApp({ credential: admin.credential.cert(serviceAccount) });

const db = admin.firestore();

// ── Change Password Endpoint ──────────────────────────────────
app.post("/change-password", async (req, res) => {
  const { uid, newPassword, adminToken } = req.body;

  // 1. Basic validation
  if (!uid || !newPassword || !adminToken) {
    return res.status(400).json({ error: "Missing uid, newPassword, or adminToken" });
  }

  if (newPassword.length < 6) {
    return res.status(400).json({ error: "Password must be at least 6 characters" });
  }

  try {
    // 2. Verify the admin token (Firebase ID token of the logged-in admin)
    const decoded = await admin.auth().verifyIdToken(adminToken);

    // 3. Check if the requester is in the 'admins' Firestore collection
    const adminDoc = await db.collection("admins").doc(decoded.uid).get();
    if (!adminDoc.exists) {
      return res.status(403).json({ error: "Permission denied. Not an admin." });
    }

    // 4. Change the target user's password
    await admin.auth().updateUser(uid, { password: newPassword });

    return res.json({ success: true });

  } catch (e) {
    return res.status(500).json({ error: e.message });
  }
});

app.get("/", (req, res) => res.send("Password server running."));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log("Server running on port " + PORT));
