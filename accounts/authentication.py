import jwt
import datetime
from django.conf import settings
from django.contrib.auth.models import User
from rest_framework import authentication, exceptions

class JWTAuthentication(authentication.BaseAuthentication):
    def authenticate(self, request):
        auth_header = request.headers.get('Authorization')
        if not auth_header:
            return None

        try:
            prefix, token = auth_header.split(' ')
            if prefix.lower() != 'bearer':
                return None
        except ValueError:
            return None

        try:
            payload = jwt.decode(
                token,
                settings.JWT_SETTINGS['SECRET_KEY'],
                algorithms=[settings.JWT_SETTINGS['ALGORITHM']]
            )
        except jwt.ExpiredSignatureError:
            raise exceptions.AuthenticationFailed('Token expired')
        except jwt.InvalidTokenError:
            raise exceptions.AuthenticationFailed('Invalid token')

        try:
            user = User.objects.get(id=payload['user_id'])
        except User.DoesNotExist:
            raise exceptions.AuthenticationFailed('User not found')

        return (user, None)


def create_access_token(user_id):
    expire = datetime.datetime.utcnow() + datetime.timedelta(
        seconds=settings.JWT_SETTINGS['ACCESS_TOKEN_LIFETIME']
    )
    return jwt.encode(
        {'user_id': user_id, 'exp': expire},
        settings.JWT_SETTINGS['SECRET_KEY'],
        algorithm=settings.JWT_SETTINGS['ALGORITHM']
    )


def create_refresh_token(user_id):
    expire = datetime.datetime.utcnow() + datetime.timedelta(
        seconds=settings.JWT_SETTINGS['REFRESH_TOKEN_LIFETIME']
    )
    return jwt.encode(
        {'user_id': user_id, 'exp': expire, 'type': 'refresh'},
        settings.JWT_SETTINGS['SECRET_KEY'],
        algorithm=settings.JWT_SETTINGS['ALGORITHM']
    )
