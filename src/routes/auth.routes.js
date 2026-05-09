import express from "express";
import { 
    registerUser, loginUser, logoutUser, refreshAccessToken, 
    getActiveSessions, revokeSession, sendRegistrationOtp, verifyLogin 
} from "../controller/auth.controller.js";
import verifyJWT from "../middleware/auth.middleware.js";

const router = express.Router();

// Public routes (no auth needed)
router.post("/send-registration-otp", sendRegistrationOtp);
router.post("/register", registerUser);
router.post("/login", loginUser); // Step 1: Send OTP
router.post("/verify-login", verifyLogin); // Step 2: Verify OTP and get tokens
router.post("/refresh-token", refreshAccessToken);

// Protected routes (requires valid access token)
router.post("/logout", verifyJWT, logoutUser);
router.get("/sessions", verifyJWT, getActiveSessions);
router.delete("/sessions/:sessionId", verifyJWT, revokeSession);

export default router;