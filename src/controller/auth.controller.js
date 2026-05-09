import User from "../models/user.model.js";
import jwt from "jsonwebtoken";
import Session from "../models/session.model.js";
import crypto from "crypto";
import Otp from "../models/otp.model.js";
import sendEmail from "../utils/sendEmail.js";

// Helper to generate a 6-digit OTP
const generateOTP = () => Math.floor(100000 + Math.random() * 900000).toString();

// Generate Access Token (short-lived: 15 minutes)
const generateAccessToken = (user) => {
    return jwt.sign(
        { _id: user._id, email: user.email, name: user.name },
        process.env.ACCESS_TOKEN_SECRET,
        { expiresIn: process.env.ACCESS_TOKEN_EXPIRY }
    );
};

// Generate Refresh Token (long-lived: 7 days)
const generateRefreshToken = (user) => {
    return jwt.sign(
        { _id: user._id },
        process.env.REFRESH_TOKEN_SECRET,
        { expiresIn: process.env.REFRESH_TOKEN_EXPIRY }
    );
};

// Helper: Generate both tokens, save refresh token to user, and create a session
const generateAccessAndRefreshTokens = async (userId, ip) => {
    const user = await User.findById(userId);
    const accessToken = generateAccessToken(user);
    const refreshToken = generateRefreshToken(user);

    // Store refresh token in the user document
    user.refreshToken = refreshToken;
    await user.save({ validateBeforeSave: false });

    // Create a new session with a hashed refresh token
    const refreshTokenHash = hashToken(refreshToken);
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000); // 7 days

    const session = await Session.create({
        userId: user._id,
        refreshTokenHash,
        ip: ip || "unknown",
        expiresAt
    });

    return { accessToken, refreshToken, sessionId: session._id };
};

// Cookie options
const cookieOptions = {
    httpOnly: true,
    secure: true,
    sameSite: "strict"
};

// ─── REGISTER ────────────────────────────────────────────────

// Hash a refresh token before storing it in the session
const hashToken = (token) => {
    return crypto
        .createHash("sha256")
        .update(token)
        .digest("hex");
};

const createSession = async (userId, refreshToken, ip) => {

    const refreshTokenHash = hashToken(refreshToken);

    const expiresAt = new Date(
        Date.now() + 7 * 24 * 60 * 60 * 1000
    );

    const session = await Session.create({
        userId,
        refreshTokenHash,
        ip: ip || "unknown",
        expiresAt
    });

    return session;
};
// ─── SEND REGISTRATION OTP ───────────────────────────────────
async function sendRegistrationOtp(req, res) {
    try {
        const { email } = req.body;

        if (!email) {
            return res.status(400).json({ message: "Email is required" });
        }

        const userExists = await User.findOne({ email });
        if (userExists) {
            return res.status(409).json({ message: "User with this email already exists" });
        }

        const otp = generateOTP();
        
        // Save OTP
        await Otp.create({ email, otp, type: "register" });

        // Send Email
        await sendEmail({
            email,
            subject: "Your Registration OTP",
            message: `Your OTP for registration is ${otp}. It is valid for 5 minutes.`
        });

        return res.status(200).json({ message: "OTP sent to your email" });
    } catch (error) {
        console.error("Send Registration OTP error:", error);
        return res.status(500).json({ message: "Internal server error" });
    }
}

// ─── REGISTER ────────────────────────────────────────────────
async function registerUser(req, res) {
    try {
        const { name, email, password, otp } = req.body;

        if (!name || !email || !password || !otp) {
            return res.status(400).json({ message: "All fields including OTP are required" });
        }

        // Verify OTP
        const validOtp = await Otp.findOne({ email, otp, type: "register" });
        if (!validOtp) {
            return res.status(400).json({ message: "Invalid or expired OTP" });
        }

        const userExists = await User.findOne({ email });
        if (userExists) {
            return res.status(409).json({ message: "User with this email already exists" });
        }

        const user = await User.create({ name, email, password });

        // Delete the used OTP
        await Otp.deleteOne({ _id: validOtp._id });

        // Remove sensitive fields from response
        const createdUser = await User.findById(user._id).select("-password -refreshToken");

        return res.status(201).json({
            message: "User registered successfully",
            user: createdUser
        });
    } catch (error) {
        console.error("Register error:", error);
        return res.status(500).json({ message: "Internal server error" });
    }
}

// ─── LOGIN ───────────────────────────────────────────────────
// ─── LOGIN (STEP 1) ──────────────────────────────────────────
async function loginUser(req, res) {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({ message: "All fields are required" });
        }

        const user = await User.findOne({ email });
        if (!user) {
            return res.status(404).json({ message: "User not found" });
        }

        // Validate password
        const isPasswordValid = await user.isPasswordCorrect(password);
        if (!isPasswordValid) {
            return res.status(401).json({ message: "Invalid credentials" });
        }

        // Generate and send OTP
        const otp = generateOTP();
        await Otp.create({ email, otp, type: "login" });

        await sendEmail({
            email,
            subject: "Your Login OTP",
            message: `Your OTP for login is ${otp}. It is valid for 5 minutes.`
        });

        return res.status(200).json({
            message: "OTP sent to your email. Please verify to continue."
        });
    } catch (error) {
        console.error("Login error:", error);
        return res.status(500).json({ message: "Internal server error" });
    }
}

// ─── VERIFY LOGIN (STEP 2) ───────────────────────────────────
async function verifyLogin(req, res) {
    try {
        const { email, otp } = req.body;

        if (!email || !otp) {
            return res.status(400).json({ message: "Email and OTP are required" });
        }

        // Verify OTP
        const validOtp = await Otp.findOne({ email, otp, type: "login" });
        if (!validOtp) {
            return res.status(400).json({ message: "Invalid or expired OTP" });
        }

        const user = await User.findOne({ email });
        if (!user) {
            return res.status(404).json({ message: "User not found" });
        }

        // Delete the used OTP
        await Otp.deleteOne({ _id: validOtp._id });

        // Get client IP address
        const clientIp = req.ip || req.headers["x-forwarded-for"] || req.connection?.remoteAddress || "unknown";

        // Generate both tokens and create a session
        const { accessToken, refreshToken, sessionId } = await generateAccessAndRefreshTokens(user._id, clientIp);

        // Get user without sensitive data
        const loggedInUser = await User.findById(user._id).select("-password -refreshToken");

        return res
            .status(200)
            .cookie("accessToken", accessToken, { ...cookieOptions, maxAge: 15 * 60 * 1000 })       // 15 min
            .cookie("refreshToken", refreshToken, { ...cookieOptions, maxAge: 7 * 24 * 60 * 60 * 1000 }) // 7 days
            .json({
                message: "Login successful",
                user: loggedInUser,
                accessToken,
                refreshToken,
                sessionId
            });
    } catch (error) {
        console.error("Verify login error:", error);
        return res.status(500).json({ message: "Internal server error" });
    }
}

// ─── LOGOUT ──────────────────────────────────────────────────
async function logoutUser(req, res) {
    try {
        // Get refresh token from cookies or request body
        const incomingRefreshToken = req.cookies?.refreshToken || req.body?.refreshToken;

        if (incomingRefreshToken) {
            // Revoke the specific session associated with this refresh token
            const incomingHash = hashToken(incomingRefreshToken);
            await Session.findOneAndUpdate(
                { userId: req.user._id, refreshTokenHash: incomingHash, revoked: false },
                { $set: { revoked: true } }
            );
        } else {
            // Fallback: If no specific token is provided but user is authenticated, 
            // you might want to revoke all or just rely on clearing cookies.
            // For now, we revoke all active sessions for safety.
            await Session.updateMany(
                { userId: req.user._id, revoked: false },
                { $set: { revoked: true } }
            );
        }

        // Remove refresh token from DB (req.user is set by auth middleware)
        await User.findByIdAndUpdate(
            req.user._id,
            { $unset: { refreshToken: 1 } },
            { new: true }
        );

        return res
            .status(200)
            .clearCookie("accessToken", cookieOptions)
            .clearCookie("refreshToken", cookieOptions)
            .json({ message: "Logged out successfully" });
    } catch (error) {
        console.error("Logout error:", error);
        return res.status(500).json({ message: "Internal server error" });
    }
}

// ─── REFRESH ACCESS TOKEN ────────────────────────────────────
async function refreshAccessToken(req, res) {
    try {
        // Get refresh token from cookies or request body
        const incomingRefreshToken = req.cookies?.refreshToken || req.body?.refreshToken;

        if (!incomingRefreshToken) {
            return res.status(401).json({ message: "Refresh token is required" });
        }

        // Verify the refresh token
        let decoded;
        try {
            decoded = jwt.verify(incomingRefreshToken, process.env.REFRESH_TOKEN_SECRET);
        } catch (err) {
            return res.status(401).json({ message: "Invalid or expired refresh token" });
        }

        // Find the user and check if stored refresh token matches
        const user = await User.findById(decoded._id);
        if (!user) {
            return res.status(401).json({ message: "Invalid refresh token" });
        }

        if (user.refreshToken !== incomingRefreshToken) {
            return res.status(401).json({ message: "Refresh token is expired or has been used" });
        }

        // Validate the session — find an active, non-revoked session with matching hash
        const incomingHash = hashToken(incomingRefreshToken);
        const session = await Session.findOne({
            userId: user._id,
            refreshTokenHash: incomingHash,
            revoked: false
        });

        if (!session) {
            return res.status(401).json({ message: "Session not found or has been revoked" });
        }

        // Check if session has expired
        if (session.expiresAt < new Date()) {
            session.revoked = true;
            await session.save();
            return res.status(401).json({ message: "Session has expired" });
        }

        // Revoke the old session (token rotation)
        session.revoked = true;
        await session.save();

        // Get client IP address
        const clientIp = req.ip || req.headers["x-forwarded-for"] || req.connection?.remoteAddress || "unknown";

        // Generate new token pair and create a new session
        const { accessToken, refreshToken: newRefreshToken, sessionId } = await generateAccessAndRefreshTokens(user._id, clientIp);

        return res
            .status(200)
            .cookie("accessToken", accessToken, { ...cookieOptions, maxAge: 15 * 60 * 1000 })
            .cookie("refreshToken", newRefreshToken, { ...cookieOptions, maxAge: 7 * 24 * 60 * 60 * 1000 })
            .json({
                message: "Access token refreshed",
                accessToken,
                refreshToken: newRefreshToken,
                sessionId
            });
    } catch (error) {
        console.error("Refresh token error:", error);
        return res.status(500).json({ message: "Internal server error" });
    }
}

// ─── GET ACTIVE SESSIONS ───────────────────────────────────────
async function getActiveSessions(req, res) {
    try {
        const sessions = await Session.find({
            userId: req.user._id,
            revoked: false,
            expiresAt: { $gt: new Date() }
        }).select("-refreshTokenHash"); // Do not expose the token hash

        return res.status(200).json({
            message: "Active sessions retrieved",
            sessions
        });
    } catch (error) {
        console.error("Get sessions error:", error);
        return res.status(500).json({ message: "Internal server error" });
    }
}

// ─── REVOKE SPECIFIC SESSION ─────────────────────────────────
async function revokeSession(req, res) {
    try {
        const { sessionId } = req.params;

        if (!sessionId) {
            return res.status(400).json({ message: "Session ID is required" });
        }

        const session = await Session.findOneAndUpdate(
            { _id: sessionId, userId: req.user._id, revoked: false },
            { $set: { revoked: true } },
            { new: true }
        );

        if (!session) {
            return res.status(404).json({ message: "Session not found or already revoked" });
        }

        return res.status(200).json({
            message: "Session revoked successfully"
        });
    } catch (error) {
        console.error("Revoke session error:", error);
        return res.status(500).json({ message: "Internal server error" });
    }
}

export { registerUser, loginUser, logoutUser, refreshAccessToken, getActiveSessions, revokeSession, sendRegistrationOtp, verifyLogin };
