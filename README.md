# Entropy Sentinel — Deployment Guide

## Project Structure
```
fproject/
├── server.js           ← Node.js backend (Express)
├── predict.py          ← Python AI engine (RandomForest)
├── sentinel_brain.pkl  ← Trained ML model
├── sentinel.db         ← SQLite database
├── package.json        ← Node dependencies
├── public/
│   └── fp.html         ← Frontend (move here)
└── README.md
```

---

## Setup Steps

### 1. Prerequisites
- Node.js >= 18
- Python >= 3.8
- pip

### 2. Install Node dependencies
```bash
npm install
```

### 3. Install Python dependencies
```bash
pip install joblib scikit-learn pandas
```

### 4. Move frontend to public folder
```bash
mkdir -p public
mv fp.html public/fp.html
```

### 5. Run the server
```bash
npm start
# Server starts at http://localhost:3000
```

### 6. Open in browser
```
http://localhost:3000/fp.html
```

---

## Environment Variables (optional)

| Variable         | Default                  | Description                        |
|------------------|--------------------------|------------------------------------|
| `PORT`           | `3000`                   | Server port                        |
| `ADMIN_SECRET`   | `sentinel-admin-2024`    | Change this before going live!     |
| `ALLOWED_ORIGIN` | `*`                      | Set to your domain in production   |

```bash
# Example
ADMIN_SECRET=my-secret-key PORT=8080 npm start
```

---

## API Endpoints

| Method | Endpoint            | Auth           | Description               |
|--------|---------------------|----------------|---------------------------|
| POST   | /api/register       | None           | Register new user         |
| POST   | /api/login          | None           | Login (rate limited)      |
| GET    | /api/admin/logs     | x-admin-token  | Fetch all logs + users    |
| POST   | /api/ai-analyze     | None           | AI password strength      |

---

## Fixes Applied

| # | File        | Issue                                       | Fix                                      |
|---|-------------|---------------------------------------------|------------------------------------------|
| 1 | predict.py  | Missing 3 features (model crashed always)   | Added num_chars, num_vowels, num_syllables |
| 2 | fp.html     | No fetch() calls — backend never used       | Wired all APIs to register/login/admin/AI |
| 3 | server.js   | Plain-text passwords stored in auth_logs    | Removed — logs now store status + IP only |
| 4 | server.js   | /api/admin/logs had zero authentication     | Protected with x-admin-token middleware  |
| 5 | server.js   | exec() took raw user input (cmd injection)  | Base64-only characters sanitized before exec |
| 6 | server.js   | CORS open to all origins                    | Configurable via ALLOWED_ORIGIN env var  |
| 7 | server.js   | No rate limiting                            | 20 attempts/15min on login, 10/hr on register |
| 8 | server.js   | No input validation                         | Added validateInput() for all endpoints  |
| 9 | sentinel.db | Missing role column in operatives           | Added role column (user/admin)           |
|10 | package.json| express-rate-limit missing                  | Added to dependencies                    |
