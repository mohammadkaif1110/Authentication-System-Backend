import dotenv from "dotenv";
dotenv.config();

if (!process.env.MONGO_URI) {
    throw new Error("MONGO_URI is not defined");
}
if (!process.env.PORT) {
    throw new Error("PORT is not defined");
}

export const MONGO_URI = process.env.MONGO_URI;
export const PORT = process.env.PORT;