# JWT Authentication System

## Project Description

This project is a secure authentication system built with FastAPI and JWT authentication.

The system includes:

- User registration
- User login
- JWT access token authentication
- Refresh token authentication
- Logout system
- Password hashing with bcrypt
- Role-based authorization
- Rate limiting protection
- Protected routes
- Profile update
- Password changing

---

## Technologies

- Python
- FastAPI
- SQLAlchemy
- JWT
- bcrypt
- SQLite

---

## Security Features

- Access token expiration (15 minutes)
- Refresh token expiration (7 days)
- Password hashing using bcrypt
- Bearer token authentication
- Login rate limiting
- Password validation
- Protected routes middleware

---

## Installation

Install dependencies:

```bash
pip install -r requirements.txt