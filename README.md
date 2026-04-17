# 🔐 PassForge — Enterprise Password Strength Analyzer

![Status](https://img.shields.io/badge/Status-Active-success)
[![Python](https://img.shields.io/badge/Python-3.9%2B-blue?logo=python)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.0-green?logo=flask)](https://flask.palletsprojects.com/)
[![License](https://img.shields.io/badge/License-MIT-purple)](LICENSE)

A **production-quality, enterprise-grade password strength analyzer** built with Python and Flask.
Designed to demonstrate real-world cybersecurity principles including entropy analysis, pattern detection, and secure password practices.

---

## 🌍 Live Demo

> 🚧 Coming soon (deploy on Render / Railway)

Run locally:

```
http://127.0.0.1:5000
```

---

## 🎬 Demo Preview

> *(Add a GIF here later for maximum impact)*
> `/screenshots/demo.gif`

---

## ✨ Features

### 🧠 Analysis Engine

* Scoring system (0–100)
* Shannon entropy calculation
* Pattern detection (keyboard, sequences, repetition)
* Common password detection (breach list)

### 🖥 CLI Tool

* Secure input via `getpass`
* ANSI colored output
* Arabic & English support
* Batch processing mode

### 🌐 Web Application (Flask)

* Live analysis (real-time)
* Animated score ring
* Gradient strength bar
* Issues & suggestions panels
* Dark / Light mode
* Arabic / English toggle (RTL support)
* Fully responsive UI

---

## 💡 Why This Project Matters

Weak passwords remain one of the most critical security vulnerabilities.

PassForge helps users and developers understand:

* How password strength is evaluated
* Why entropy matters
* How predictable patterns reduce security

This project bridges **theory and practical cybersecurity**.

---

## 📁 Project Structure

```
password-analyzer/
├── app.py
├── cli.py
├── analyzer/
│   ├── core.py
│   ├── entropy.py
│   └── patterns.py
├── static/
├── templates/
├── common_passwords.txt
├── requirements.txt
└── README.md
```

---

## 🚀 Installation

```bash
git clone https://github.com/yourname/password-analyzer.git
cd password-analyzer

python -m venv venv
source venv/bin/activate
venv\Scripts\activate

pip install -r requirements.txt
```

---

## 💻 Usage

### Web App

```bash
python app.py
```

### CLI

```bash
python cli.py
python cli.py --lang ar
```

---

## 📊 Scoring System

| Category | Max Points |
| -------- | ---------- |
| Length   | 30         |
| Variety  | 40         |
| Entropy  | 30         |
| Patterns | -40        |

---

## 🔬 Security Concepts

### Entropy

* < 28 → Weak
* 60+ → Strong
* 100+ → Practically uncrackable

### Patterns

* qwerty → predictable
* aaa111 → repetition
* 20001985 → guessable

---

## 🌐 API

```
POST /analyze
```

Returns JSON with score, entropy, issues, suggestions.

---

## 🔒 Security Notes

* Passwords are never stored
* No external API calls
* Input limited to prevent abuse

---

## 🧪 Future Improvements

* 🔐 HaveIBeenPwned integration
* 🤖 AI-based password suggestions
* 📱 PWA mobile version
* 🔑 Password generator module

---

## 🤝 Contributing

```bash
python -m pytest
flake8 analyzer/
```

---

## 📄 License

MIT License

```
