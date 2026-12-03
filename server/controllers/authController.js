import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { config } from '../config/config.js';
import userModel from '../models/userModel.js';

export const register = async (req, res) => {
    const { username, email, password } = req.body;

    try {
        const userExist = await userModel.findOne({
            $or : [
                {username}, 
                {email}
            ]
        }); 

        if (userExist) {
            return res.json({
                success: false,
                message: "User already exists"
            });
        };


        const hashedPassword = await bcrypt.hash(password, 10);

        const user = await userModel.create({
            username,
            email,
            password: hashedPassword
        });

        const accessToken = jwt.sign(
            { id: user._id },
            config.JWT_SECRET,
            { expiresIn: '15m' }
        );

        const refreshToken = jwt.sign(
            { id: user._id },
            config.JWT_SECRET,
            { expiresIn: '7d' }
        );

        res.cookie("refreshToken", refreshToken, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: "strict",
            maxAge: 7 * 24 * 60 * 60 * 1000 // 7 days
        });



        return res.status(201).json({
            success: true,
            message: 'User registered successfully',
            user: {
                username: user.username,
                email: user.email,
            },
            accessToken
        });


    } catch (error) {
        return res.json({
            success: false, 
            message: error.message
        });
    }
}

export const getUser = async (req, res) => {
    try {
        const authHeader  = req.headers.authorization;

        if (!authHeader || !authHeader.startsWith('Bearer ')) {
            return res.status(401).json({
                success: false,
                message: 'Not authorized. Token missing.'
            });
        }

        const token = authHeader.split(' ')[1];

        const decoded = jwt.verify(token, config.JWT_SECRET);

        const user = await userModel.findById(decoded.id).select('-password');

        if (!user) {
            return res.status(401).json({
                success: false,
                message: "No user exists."
            })
        }

        return res.status(200).json({
            success: true,
            message: 'User fetched successfully',
            user: {
                username: user.username,
                email: user.email
            }
        });
    } catch(error) {
        return res.status(401).json({
            success: false,
            message: 'Invalid or expired token'
        });
    }
}

export const refreshToken = async (req, res) => {
    try {
        const refreshToken = req.cookies.refreshToken;

        if (!refreshToken) {
            return res.status(401).json({
                message: 'Not authorized'
            });
        }
        
        
        const decoded = jwt.verify(
            refreshToken,
            config.JWT_SECRET
        );

        const accessToken = jwt.sign(
            { id: decoded.id },
            config.JWT_SECRET,
            { expiresIn: '15m' }
        );

        return res.status(200).json({
            message: 'Access token refreshed successfully',
            accessToken
        });

    } catch (error) {
        return res.status(401).json({
            message: 'Invalid or expired refresh token'
        });
    }
};