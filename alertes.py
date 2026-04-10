import asyncio
import os
from dotenv import load_dotenv
from telegram import Bot
import requests as req

load_dotenv()

TOKEN = os.getenv("TELEGRAM_TOKEN")
CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")

async def envoyer_alerte(message):
    try:
        bot = Bot(token=TOKEN)
        await bot.send_message(chat_id=CHAT_ID, text=message)
    except Exception as e:
        print(f"[-] Erreur Telegram : {e}")

def envoyer_dashboard(ip, type_attaque, nb_connexions, nb_ports):
    try:
        req.post("http://127.0.0.1:8000/alerte", json={
            "ip": ip,
            "type_attaque": type_attaque,
            "nb_connexions": nb_connexions,
            "nb_ports": nb_ports
        })
    except Exception as e:
        print(f"[-] Erreur dashboard : {e}")
    
def alerter(message):
    asyncio.run(envoyer_alerte(message))

    