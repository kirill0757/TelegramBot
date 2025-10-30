TOKEN = "8453604987:AAHgFonMqvqdmBwRI1HDWF2VRc9pZLcXZHs"  # Telegram Bot Token
HYBRID_API_KEY = "qhnfaytg920a5f739tqruixn970837781eswe4blbe24da5btudukqsda915a26d"
VT_API_KEY = "59dde9547b40bc268dc3a77249cb6d5a2476f381ca081027127df633bd58f695"
METADEFENDER_API_KEY = "e8b90bd2f716be384abe9027a4ca8267"

from telegram import Update, ReplyKeyboardMarkup
from telegram.ext import ApplicationBuilder, CommandHandler, MessageHandler, ContextTypes, filters
import requests
import os
import time

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    keyboard = [
        ["Проверить файл на вирусы"]
    ]
    reply_markup = ReplyKeyboardMarkup(keyboard, resize_keyboard=True)
    await update.message.reply_text("Привет! Я ваш Telegram-бот 😊\nВыберите действие:", reply_markup=reply_markup)

async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text("Чем могу помочь?")

async def handle_menu(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if update.message.text == "Проверить файл на вирусы":
        await update.message.reply_text("Пришли мне файл для проверки!")

# 1. Hybrid Analysis
def scan_file_hybrid(file_path, file_name, user_agent="Falcon Sandbox"):
    url = "https://www.hybrid-analysis.com/api/v2/submit/file"
    headers = {"api-key": HYBRID_API_KEY, "user-agent": user_agent}
    files = {"file": (file_name, open(file_path, "rb"))}
    data = {"environment_id": "100"}
    try:
        response = requests.post(url, headers=headers, files=files, data=data, timeout=60)
        if response.status_code in (200, 201):
            return response.json()
    except:
        pass
    return None

def get_hybrid_report(job_id, user_agent="Falcon Sandbox"):
    url = f"https://www.hybrid-analysis.com/api/v2/report/{job_id}/summary"
    headers = {"api-key": HYBRID_API_KEY, "user-agent": user_agent}
    for _ in range(20):
        try:
            resp = requests.get(url, headers=headers, timeout=30)
            if resp.status_code == 200 and 'verdict' in resp.text:
                return resp.json()
        except:
            pass
        time.sleep(3)
    return None

# 2. VirusTotal
def scan_file_virustotal(file_path):
    url = "https://www.virustotal.com/api/v3/files"
    headers = {"x-apikey": VT_API_KEY}
    with open(file_path, "rb") as f:
        files = {"file": (os.path.basename(file_path), f)}
        try:
            response = requests.post(url, headers=headers, files=files, timeout=60)
            if response.status_code in (200, 202):
                return response.json()
        except:
            pass
    return None

def get_vt_analysis_report(analysis_id):
    url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
    headers = {"x-apikey": VT_API_KEY}
    for _ in range(20):
        try:
            response = requests.get(url, headers=headers, timeout=30)
            if response.status_code == 200 and response.json()["data"]["attributes"]["status"] == "completed":
                return response.json()
        except:
            pass
        time.sleep(3)
    return None

# 3. Metadefender Cloud
def scan_file_metadefender(file_path):
    url = 'https://api.metadefender.com/v4/file'
    headers = {'apikey': METADEFENDER_API_KEY}
    try:
        with open(file_path, 'rb') as f:
            response = requests.post(url, headers=headers, files={'file': f}, timeout=60)
        if response.status_code == 200:
            return response.json()['data_id']
    except:
        pass
    return None

def get_metadefender_report(data_id):
    url = f'https://api.metadefender.com/v4/file/{data_id}'
    headers = {'apikey': METADEFENDER_API_KEY}
    for _ in range(20):
        try:
            resp = requests.get(url, headers=headers, timeout=30)
            if resp.status_code == 200:
                r = resp.json()
                if r.get('scan_results', {}).get('progress_percentage', 0) == 100:
                    return r
        except:
            pass
        time.sleep(3)
    return None

# Основной обработчик файлов
async def handle_document(update: Update, context: ContextTypes.DEFAULT_TYPE):
    file = update.message.document
    file_id = file.file_id
    new_file = await context.bot.get_file(file_id)
    file_path = f"temp_{file.file_name}"
    await new_file.download_to_drive(file_path)

    await update.message.reply_text("Файл сканируется в различных сервисах... 🔄")
    # 1. HYBRID ANALYSIS
    result = scan_file_hybrid(file_path, file.file_name)
    if result and 'job_id' in result:
        job_id = result['job_id']
        report = get_hybrid_report(job_id)
        if report:
            verdict = report.get('verdict', 'Не определено')
            threats = report.get('threat_score', 'N/A')
            msg = (f"Hybrid Analysis: результат\nВердикт: {verdict}\nThreat score: {threats}\nСсылка: https://www.hybrid-analysis.com/sample/{job_id}")
            os.remove(file_path)
            await update.message.reply_text(msg)
            return
    # 2. VIRUSTOTAL
    result_vt = scan_file_virustotal(file_path)
    if result_vt and 'data' in result_vt:
        analysis_id = result_vt['data']['id']
        analysis_result = get_vt_analysis_report(analysis_id)
        if analysis_result and 'data' in analysis_result:
            stats = analysis_result['data']['attributes']['stats']
            total = sum(stats.values())
            msg = (
                f"VirusTotal: результат\n"
                f"🦠 Malicious: {stats.get('malicious', 0)}\n"
                f"⚠️ Suspicious: {stats.get('suspicious', 0)}\n"
                f"✅ Undetected: {stats.get('undetected', 0)}\n"
                f"☑️ Harmless: {stats.get('harmless', 0)}\n"
                f"⌛ Timeout: {stats.get('timeout', 0)}\n"
                f"Всего engines: {total}\n"
                f"Ссылка: https://www.virustotal.com/gui/file/{analysis_id}/detection"
            )
            os.remove(file_path)
            await update.message.reply_text(msg)
            return
    # 3. METADEFENDER CLOUD
    data_id = scan_file_metadefender(file_path)
    if data_id:
        mdr = get_metadefender_report(data_id)
        if mdr and 'scan_results' in mdr:
            sr = mdr['scan_results']
            infected = sr.get('total_detected_avs', 0)
            total = sr.get('total_avs', 0)
            threat = sr.get('scan_all_result_a', 'Не определено')
            msg = (
                f"Metadefender Cloud: результат\n"
                f"Обнаружено антивирусами: {infected} из {total}\nСтатус: {threat}\n"
                f"Ссылка: https://metadefender.opswat.com/results/file/{data_id}"
            )
            os.remove(file_path)
            await update.message.reply_text(msg)
            return
    os.remove(file_path)
    await update.message.reply_text("Файл не удалось проверить ни одним сервисом.")

import logging
logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s", level=logging.INFO
)

if __name__ == "__main__":
    app = ApplicationBuilder().token(TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", help_command))
    app.add_handler(MessageHandler(filters.TEXT & (~filters.COMMAND), handle_menu))
    app.add_handler(MessageHandler(filters.Document.ALL, handle_document))
    print('Бот запущен!')
    app.run_polling()

