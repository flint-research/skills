import jwt

SETTINGS = {"algorithms": ["HS256"]}


def current_user(token: str):
    return jwt.decode(token, key_for(token), **SETTINGS)
