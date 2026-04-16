# 🌱 FoodBridge — Community Food Bank Network

Connecting surplus food to communities across Bengaluru.

---

## 🚀 Deploy on Render (Free)

1. Push this folder to a GitHub repo
2. Go to [render.com](https://render.com) → New → Web Service
3. Connect your repo
4. Set:
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --timeout 120`
5. Click **Deploy**

> ⚠️ **Note:** Render free tier has an **ephemeral filesystem** — the SQLite DB resets on each deploy/restart. For persistence, add a Render Disk (paid) mounted at `/data` and set env var `DB_DIR=/data`.

---

## 💻 Run Locally

```bash
pip install -r requirements.txt
python3 start.py
# → http://localhost:5000
```

---

## 👤 Demo Credentials

| Role     | Email                        | Password   |
|----------|------------------------------|------------|
| Admin    | admin@foodbridge.org         | Admin@123  |
| Staff    | divya@foodbridge.org         | Staff@123  |
| Donor    | freshmart@store.com          | Donor@123  |
| NGO      | nisha@robinhoodarmy.com      | Ngo@123    |
| NGO      | pickup@akshayapatra.org      | Ngo@123    |

---

## 📁 File Structure

```
foodbridge/
├── app.py          ← Flask backend (API + serves index.html)
├── index.html      ← Full SPA frontend (no build step needed)
├── requirements.txt
├── Procfile        ← For Render/Heroku
├── render.yaml     ← One-click Render config
└── start.py        ← Local dev launcher
```

## 🔧 Environment Variables (optional)

| Variable     | Default                              | Description              |
|-------------|--------------------------------------|--------------------------|
| `SECRET_KEY` | hardcoded dev key                   | Flask session secret     |
| `DB_DIR`     | `./instance`                        | Directory for SQLite DB  |
| `PORT`       | set by Render automatically         | Port gunicorn listens on |
