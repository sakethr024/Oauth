import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import userModel from '../models/userModel.js';
import transporter from '../config/nodemailer.js';

import  {EMAIL_VERIFY_TEMPLATE,PASSWORD_RESET_TEMPLATE} from '../config/emailTemplates.js';
// const { JsonWebTokenError } = jwt;



export const register = async (req, res) => {
    const { name, email, password } = req.body;


    if (!name || !email || !password) {
        return res.json({ success: false, message: "Missing Details" })
    }
    try {
        const existingUser = await userModel.findOne({ email });
        if (existingUser) {
            return res.json({ success: false, message: "User already exist" });
        }
        const hashedPassword = await bcrypt.hash(password, 10);
        const user = new userModel({ name, email, password: hashedPassword });
        await user.save();

        //token generation 
        const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: '7d' });


        res.cookie('token', token, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'strict',
            maxAge: 7 * 24 * 60 * 60 * 1000
        });
        //sending welcome email
        const mailOptions={
            from:process.env.SENDER_EMAIL,
            to:email,
            subject:'WELCOME TO Oauth',
            text:`Welcome to Oauth Website. Your account has been created with email id:${email}`
        }

        await transporter.sendMail(mailOptions);

        return res.json({ success: true });
    } catch (error) {
        res.json({ success: false, message: error.message })
    }
}

export const login = async (req, res) => {
    const { email, password } = req.body;
    if (!email || !password) {
        return res.json({ success: false, message: 'Email and password are required' })

    }

    try {
        const user = await userModel.findOne({ email });
        if (!user) {
            return res.json({ success: false, message: 'invalid email' })
        }
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.json({ success: false, message: 'invalid password' });
        }
        //token generation 
        const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: '7d' });


        res.cookie('token', token, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'strict',
            maxAge: 7 * 24 * 60 * 60 * 1000
        });

        return res.json({ success: true });
    } catch (error) {
        return res.json({ success: false, message: error.message });
    }
}

export const logout = async (req, res) => {
    try {
        res.clearCookie('token', {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'strict',
        })

        return res.json({ success: true, message: "Logged Out" })
    } catch (error) {
        return res.json({ success: false, message: error.message });
    }
}

//SEND VERIFICATION OTP TO USER EMAIL
export const sendVerifyOtp= async(req,res)=>{
    try{
         const userId = req.userId; 

        const user =await userModel.findById(userId);

        if (!user) {
            return res.json({ success: false, message: "User not found" });
    }
        if(user.isAccountVerified){
            res.json({success:false ,message:"Account Already Verified"});
        }
        const otp =String(Math.floor(100000+Math.random()*900000));

        user.verifyOtp =otp;
        user.verifyOtpExpireAt=Date.now()+24*60*60*1000;

        await user.save();

        const mailOption = {
            from:process.env.SENDER_EMAIL,
            to:user.email,
            subject:'Account Verification Otp',
            text:`Your OTP is ${otp}. Verify your account using this OTP.`,html:EMAIL_VERIFY_TEMPLATE.replace("{{otp}}",otp).replace("{{email}}",user.email)
        }

        await transporter.sendMail(mailOption);

        res.json({success:true,message :'Verification OPT sent on Email'});

    }catch(error){
        res.json({success: false,message:error.message});
    }
}


//verify the email using the otp
export const verifyEmail= async(req,res)=>{
     const { otp } = req.body; // ✅ only otp from body
    const userId = req.userId; // ✅ from middleware

    if(!userId || !otp){
        return res.json({success:false,message:'Missing Details'});

    }

    try{
        const user =await userModel.findById(userId);

        if(!user){
            return res.json({success:false,message:'User not found'});
        }

        if(user.verifyOtp===''  || user.verifyOtp !==otp){
            return res.json({success:false,message:"invalid OTP"});
        }

        if(user.verifyOtpExpireAt <Date.now()){
            return res.json({success:false,message:'OTP EXPIRED'}); 
        }

        user.isAccountVerified=true;

        user.verifyOtp='';
        user.verifyOtpExpireAt=0;

        await user.save();
        return res.json({success:true,message:"OTP Verified Successfully"});
    }catch(error){
        return res.json({success:false,message:error.message})
    }
}

//check if user is authenticated
export const isAuthenticated =async (req,res)=>{
   try{
        //
        return res.json({success:true});
   }catch(error){
     res.json({success:false,message:error.message});
   } 
}

//send password reset otp

export const sendResetOtp =async(req,res)=>{
    const {email} =req.body;

    if(!email){
        return res.json({success:false,message:'email is required'});

    }
    try{
        const user=await userModel.findOne({email});
        if(!user){
            return res.json({success:false,message:"User not Found"})
        }
         const otp =String(Math.floor(100000+Math.random()*900000));

        user.resetOtp =otp;
        user.resetOtpExpireAt=Date.now()+15*60*1000;

        await user.save();

        const mailOption = {
            from:process.env.SENDER_EMAIL,
            to:user.email,
            subject:'Password Reset OTP',
            text:`Your OTP for resetting your password is ${otp}.Use this Otp to proceed with resetting your password.`,html:PASSWORD_RESET_TEMPLATE.replace("{{otp}}",otp).replace("{{email}}",user.email)
        };

        await transporter.sendMail(mailOption);

        res.json({success:true,message :'OTP sent to your email id'});



    }catch(error){
        res.json({success:false,message:error.message});
    }
}

export const resetPassword =async(req,res)=>{
    const {email,otp,newPassword}=req.body;


    if(!email || !otp  || !newPassword){
        return res.json({success:false,message:'email ,otp and new password required'});
    }

    try{
        const user = await userModel.findOne({email});
        if(!user){
            return res.json({success:false,message:'user not found'});
        }

    if(user.resetOtp === "" || user.resetOtp!== otp){
        return res.json({success:false,message:'invalid opt'});
    }

    if(user.resetOtpExpireAt < Date.now()){
        return res.json({success:false,message:'otp expired'});
    }

    const hashedPassword =await bcrypt.hash(newPassword,10);

    user.password=hashedPassword;
    user.resetOtp ='';
    user.resetOtpExpireAt=0;

    await user.save();

    return res.json({success:true,message:'password has been reset successfully'});

    }catch(error){
        res.json({success:false,message:error.message});
    }
}