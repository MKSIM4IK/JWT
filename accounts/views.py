import jwt
from datetime import datetime, timedelta
from django.conf import settings
from django.contrib.auth import authenticate
from django.contrib.auth.models import User
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated, AllowAny
from rest_framework import status
from .authentication import JWTAuthentication

SECRET_KEY = settings.SECRET_KEY
ACCESS_TOKEN_LIFETIME = getattr(settings, "ACCESS_TOKEN_LIFETIME", 300)
REFRESH_TOKEN_LIFETIME = getattr(settings, "REFRESH_TOKEN_LIFETIME", 3600)

def generate_jwt(user, token_type="access"):
    if token_type == "access":
        exp = datetime.utcnow() + timedelta(seconds=ACCESS_TOKEN_LIFETIME)
    else:
        exp = datetime.utcnow() + timedelta(seconds=REFRESH_TOKEN_LIFETIME)
    payload = {
        "user_id": user.id,
        "username": user.username,
        "exp": exp,
        "type": token_type
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")

class LoginView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        username = request.data.get("username")
        password = request.data.get("password")
        user = authenticate(username=username, password=password)
        if user:
            access = generate_jwt(user, "access")
            refresh = generate_jwt(user, "refresh")
            return Response({"access": access, "refresh": refresh})
        return Response({"detail": "Invalid credentials"}, status=status.HTTP_401_UNAUTHORIZED)

class RefreshView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        refresh_token = request.data.get("refresh")
        if not refresh_token:
            return Response({"detail": "Refresh token required"}, status=status.HTTP_400_BAD_REQUEST)
        try:
            payload = jwt.decode(refresh_token, SECRET_KEY, algorithms=["HS256"])
            if payload.get("type") != "refresh":
                return Response({"detail": "Invalid token type"}, status=status.HTTP_400_BAD_REQUEST)
            user = User.objects.get(id=payload["user_id"])
            access = generate_jwt(user, "access")
            return Response({"access": access})
        except jwt.ExpiredSignatureError:
            return Response({"detail": "Refresh token expired"}, status=status.HTTP_401_UNAUTHORIZED)
        except (jwt.InvalidTokenError, User.DoesNotExist):
            return Response({"detail": "Invalid token"}, status=status.HTTP_401_UNAUTHORIZED)

class TestView(APIView):
    authentication_classes = [JWTAuthentication]
    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response({"message": f"Hello, {request.user.username}!"})
