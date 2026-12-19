import { Router } from 'express';
import * as authController from '../controllers/authController.js';


const authRouter = Router();

// Authentication routes
authRouter.post('/login', authController.login);

authRouter.post('/register', authController.register);

authRouter.get('/user', authController.getUser);

authRouter.post('/refresh-token', authController.refreshToken);

authRouter.get('/logout', authController.logout);

authRouter.get('/logout-all', authController.logoutAll);

export default authRouter;