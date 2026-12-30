from pydantic import BaseModel, EmailStr, Field

class LoginIn(BaseModel):
    user_id: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=1, max_length=128)

class UserOut(BaseModel):
    user_id: str
    full_name: str
    email: EmailStr
    role: str
    force_password_change: bool

class CreateUserIn(BaseModel):
    user_id: str = Field(min_length=2, max_length=64)
    full_name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    temporary_password: str = Field(min_length=12, max_length=128)
    role: str

class ChangePasswordIn(BaseModel):
    current_password: str
    new_password: str = Field(min_length=12, max_length=128)

class ForgotPasswordIn(BaseModel):
    user_id: str = Field(min_length=2, max_length=64)
    email: EmailStr

class ResetOTPIn(BaseModel):
    user_id: str
    email: EmailStr
    otp: str = Field(min_length=6, max_length=6)
    new_password: str = Field(min_length=12, max_length=128)
