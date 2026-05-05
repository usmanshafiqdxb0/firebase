const functions = require("firebase-functions");
const admin = require("firebase-admin");

admin.initializeApp();

exports.adminChangePassword = functions.https.onCall(async (data, context) => {
        // 1. Must be authenticated
        if (!context.auth) {
                throw new functions.https.HttpsError(
                        "unauthenticated",
                        "You must be logged in.",
                );
        }

        // 2. Must be an admin (checks Firestore 'admins' collection)
        const adminDoc = await admin
                .firestore()
                .collection("admins")
                .doc(context.auth.uid)
                .get();

        if (!adminDoc.exists) {
                throw new functions.https.HttpsError(
                        "permission-denied",
                        "Only admins can change passwords.",
                );
        }

        // 3. Validate inputs
        const {uid, newPassword} = data;

        if (!uid || typeof uid !== "string") {
                throw new functions.https.HttpsError(
                        "invalid-argument",
                        "Missing target user UID.",
                );
        }

        if (!newPassword || newPassword.length < 6) {
                throw new functions.https.HttpsError(
                        "invalid-argument",
                        "Password must be at least 6 characters.",
                );
        }

        // 4. Update the user's password via Firebase Admin SDK
        await admin.auth().updateUser(uid, {password: newPassword});

        return {success: true};
});
