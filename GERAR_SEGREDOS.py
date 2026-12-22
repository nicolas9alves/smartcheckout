"""Gera valores aleatórios para você COPIAR DIRETAMENTE ao painel do servidor.
Não salve o resultado em GitHub, prints ou slides.
"""
import secrets
print("FLASK_SECRET_KEY=", secrets.token_urlsafe(48), sep="")
print("ESP32_DEVICE_TOKEN=", secrets.token_urlsafe(40), sep="")
