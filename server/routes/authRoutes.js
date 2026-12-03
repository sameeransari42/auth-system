import { Router } from 'express';
import * as authController from '../controllers/authController.js';


const authRouter = Router();

// Authentication routes
authRouter.post('/register', authController.register);
authRouter.get('/user', authController.getUser);
authRouter.post('/refresh-token', authController.refreshToken);

export default authRouter;