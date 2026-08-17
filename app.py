
from flask import Flask, render_template, jsonify
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
import sqlite3
from datetime import datetime
import random

app = Flask(__name__)

DB = "threat_logs.db"

def init_db():
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        login_count INTEGER,
        file_access_count INTEGER,
        data_transfer REAL,
        access_hour INTEGER,
        risk_score REAL,
        status TEXT,
        created_at TEXT
    )
    """)
    conn.commit()
    conn.close()

def generate_sample_logs():
    users = ["alice", "bob", "charlie", "david", "eva"]
    rows = []

    for _ in range(150):
        username = random.choice(users)

        login_count = np.random.normal(5, 2)
        file_access = np.random.normal(20, 5)
        data_transfer = np.random.normal(500, 100)
        access_hour = random.randint(8, 18)

        if random.random() < 0.1:
            login_count *= 5
            file_access *= 6
            data_transfer *= 10
            access_hour = random.randint(0, 4)

        rows.append([
            username,
            abs(login_count),
            abs(file_access),
            abs(data_transfer),
            access_hour
        ])

    return pd.DataFrame(rows, columns=[
        "username",
        "login_count",
        "file_access_count",
        "data_transfer",
        "access_hour"
    ])

def detect_anomalies(df):
    features = df[[
        "login_count",
        "file_access_count",
        "data_transfer",
        "access_hour"
    ]]

    model = IsolationForest(contamination=0.1, random_state=42)
    model.fit(features)

    preds = model.predict(features)

    df["status"] = preds
    df["status"] = df["status"].apply(
        lambda x: "Threat Detected" if x == -1 else "Normal"
    )

    scores = model.decision_function(features)
    df["risk_score"] = np.round((1 - scores) * 100, 2)

    return df

def store_logs(df):
    conn = sqlite3.connect(DB)

    for _, row in df.iterrows():
        conn.execute("""
        INSERT INTO logs (
            username,
            login_count,
            file_access_count,
            data_transfer,
            access_hour,
            risk_score,
            status,
            created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            row["username"],
            int(row["login_count"]),
            int(row["file_access_count"]),
            float(row["data_transfer"]),
            int(row["access_hour"]),
            float(row["risk_score"]),
            row["status"],
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

    conn.commit()
    conn.close()

@app.route("/")
def dashboard():
    conn = sqlite3.connect(DB)
    df = pd.read_sql_query("SELECT * FROM logs ORDER BY id DESC LIMIT 25", conn)

    total = len(df)
    threats = len(df[df["status"] == "Threat Detected"])
    normals = len(df[df["status"] == "Normal"])

    return render_template(
        "index.html",
        logs=df.to_dict(orient="records"),
        total=total,
        threats=threats,
        normals=normals
    )

@app.route("/api/stats")
def stats():
    conn = sqlite3.connect(DB)
    df = pd.read_sql_query("SELECT * FROM logs", conn)

    return jsonify({
        "total_logs": len(df),
        "threats": int(len(df[df["status"] == "Threat Detected"])),
        "normal": int(len(df[df["status"] == "Normal"]))
    })

if __name__ == "__main__":
    init_db()

    sample_df = generate_sample_logs()
    result_df = detect_anomalies(sample_df)
    store_logs(result_df)

    app.run(debug=True)
