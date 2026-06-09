from flask import (Flask,render_template,request,jsonify,Response,redirect)
import pickle
import pandas as pd
import sqlite3
import os
import csv
from datetime import datetime
import shap
import numpy as np
from lime.lime_tabular import LimeTabularExplainer
import random
import warnings

warnings.filterwarnings("ignore")

np.random.seed(42)
random.seed(42)

app = Flask(__name__)

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

print("Loading models...")

# Stage 1 Model
with open("models/smart_xdetect_stage1_ultimate.pkl", "rb") as f:
    stage1_bundle = pickle.load(f)

print("Stage 1 Loaded")

# Stage 2 Model
with open("models/smart_xdetect_stage2_XGBOOST_Ultimate.pkl", "rb") as f:
    stage2_bundle = pickle.load(f)

print("Stage 2 Loaded")

# Scaler
with open("models/smart_xdetect_scaler.pkl", "rb") as f:
    scaler = pickle.load(f)

print("Scaler Loaded")

# DATABASE
conn = sqlite3.connect(
    "smart_xdetect.db",
    check_same_thread=False
)

cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS analysis_logs (

    id INTEGER PRIMARY KEY AUTOINCREMENT,

    timestamp TEXT,

    status TEXT,

    attack_type TEXT,

    threat_level TEXT,

    confidence REAL

)
""")

conn.commit()

# LIME EXPLAINER
lime_df = pd.read_csv("Smart_XDetect_Cleaned_Full.csv")

lime_df = lime_df[
    lime_df["label4"].astype(str).str.lower() != "benign"
]

lime_X = lime_df[stage2_bundle["features"]]

lime_explainer = LimeTabularExplainer(
    training_data=lime_X.values,
    feature_names=stage2_bundle["features"],
    class_names=list(
        stage2_bundle["label_encoder"].classes_
    ),
    mode="classification",
    random_state=42
)
feature_descriptions = {
    "network_interval-packets": "Packet Arrival Interval",
    "network_ip-flags_avg": "Average IP Flags",
    "network_ip-flags_max": "Maximum IP Flags",
    "network_ip-flags_min": "Minimum IP Flags",
    "network_ip-flags_std_deviation": "IP Flags Variation",

    "network_ip-length_avg": "Average Packet Length",
    "network_ip-length_max": "Maximum Packet Length",
    "network_ip-length_min": "Minimum Packet Length",
    "network_ip-length_std_deviation": "Packet Length Variation",

    "network_ips_all_count": "Total IP Addresses",
    "network_ips_dst_count": "Destination IP Count",
    "network_ips_src_count": "Source IP Count",

    "network_macs_all_count": "Total MAC Addresses",
    "network_macs_dst_count": "Destination MAC Count",
    "network_macs_src_count": "Source MAC Count",

    "network_packets_all_count": "Total Packet Count",
    "network_packets_dst_count": "Destination Packet Count",
    "network_packets_src_count": "Source Packet Count",

    "network_ports_all_count": "Total Port Count",
    "network_ports_dst_count": "Destination Port Count",
    "network_ports_src_count": "Source Port Count",

    "network_protocols_all_count": "Total Protocol Count",
    "network_protocols_dst_count": "Destination Protocol Count",
    "network_protocols_src_count": "Source Protocol Count",

    "network_tcp-flags-ack_count": "ACK Flag Count",
    "network_tcp-flags-rst_count": "RST Flag Count",
    "network_tcp-flags-syn_count": "SYN Flag Count",

    "network_tcp-flags_avg": "Average TCP Flags",
    "network_tcp-flags_max": "Maximum TCP Flags",
    "network_tcp-flags_min": "Minimum TCP Flags",
    "network_tcp-flags_std_deviation": "TCP Flags Variation",

    "network_time-delta_avg": "Average Time Between Packets",
    "network_time-delta_max": "Maximum Time Between Packets",
    "network_time-delta_min": "Minimum Time Between Packets",
    "network_time-delta_std_deviation": "Packet Timing Variation",

    "network_window-size_avg": "Average TCP Window Size",
    "network_window-size_max": "Maximum TCP Window Size",
    "network_window-size_min": "Minimum TCP Window Size",
    "network_window-size_std_deviation": "TCP Window Size Variation"
}

# Home Page
@app.route("/")
def home():
    return render_template("index.html")

@app.route("/stats")
def stats():

    total_logs = cursor.execute(
        """
        SELECT COUNT(*)
        FROM analysis_logs
        """
    ).fetchone()[0]

    attacks_detected = cursor.execute(
        """
        SELECT COUNT(*)
        FROM analysis_logs
        WHERE status='Malicious'
        """
    ).fetchone()[0]

    last_detection = cursor.execute(
        """
        SELECT timestamp
        FROM analysis_logs
        ORDER BY id DESC
        LIMIT 1
        """
    ).fetchone()

    return jsonify({
        "total_logs": total_logs,
        "attacks_detected": attacks_detected,
        "last_detection":
            last_detection[0]
            if last_detection
            else "-"
    })

@app.route("/logs")
def logs():

    page = request.args.get("page", 1, type=int)

    status_filter = request.args.get(
        "status",
        "all"
    )

    search = request.args.get(
        "search",
        ""
    )

    per_page = 10

    query = """
    SELECT *
    FROM analysis_logs
    WHERE 1=1
    """

    params = []

    if status_filter != "all":

        query += " AND status = ? "
        params.append(status_filter)

    if search:

        query += """
        AND (
            attack_type LIKE ?
            OR timestamp LIKE ?
        )
        """

        params.append(f"%{search}%")
        params.append(f"%{search}%")

    count_query = query.replace(
        "SELECT *",
        "SELECT COUNT(*)"
    )

    total_logs = cursor.execute(
        count_query,
        params
    ).fetchone()[0]

    offset = (page - 1) * per_page

    query += """
    ORDER BY id DESC
    LIMIT ?
    OFFSET ?
    """

    rows = cursor.execute(
        query,
        params + [per_page, offset]
    ).fetchall()

    all_rows = cursor.execute(
        "SELECT * FROM analysis_logs"
    ).fetchall()

    malicious_count = sum(
        1 for row in all_rows
        if row[2] == "Malicious"
    )

    benign_count = sum(
        1 for row in all_rows
        if row[2] == "Benign"
    )

    total_pages = (
        total_logs + per_page - 1
    ) // per_page

    return render_template(
        "history.html",
        logs=rows,
        total_logs=total_logs,
        malicious_count=malicious_count,
        benign_count=benign_count,
        page=page,
        total_pages=total_pages,
        current_status=status_filter,
        current_search=search
    )

@app.route("/clear_logs")
def clear_logs():

    conn = sqlite3.connect("smart_xdetect.db")
    cursor = conn.cursor()

    cursor.execute(
        "DELETE FROM analysis_logs"
    )

    cursor.execute(
        "DELETE FROM sqlite_sequence WHERE name='analysis_logs'"
    )

    conn.commit()
    conn.close()

    return redirect("/logs")

@app.route("/export_logs")
def export_logs():

    rows = cursor.execute(
        """
        SELECT *
        FROM analysis_logs
        ORDER BY id DESC
        """
    ).fetchall()

    def generate():

        yield "ID,Time,Status,Attack Type,Threat Level\n"

        for row in rows:

            yield (
                f"{row[0]},"
                f"{row[1]},"
                f"{row[2]},"
                f"{row[3]},"
                f"{row[4]}\n"
            )

    return Response(
        generate(),
        mimetype="text/csv",
        headers={
            "Content-Disposition":
            "attachment; filename=analysis_logs.csv"
        }
    )

# Prediction Route
@app.route("/predict", methods=["POST"])
def predict():

    if "file" not in request.files:
        return jsonify({
            "success": False,
            "message": "No file uploaded"
        })

    file = request.files["file"]

    if file.filename == "":
        return jsonify({
            "success": False,
            "message": "No file selected"
        })

    file_path = os.path.join(UPLOAD_FOLDER, file.filename)
    file.save(file_path)

    try:

        # Read CSV
        df = pd.read_csv(file_path)

        sample = df.iloc[[0]]
        

        # STAGE 1
        stage1_features = stage1_bundle["features"]

        X1 = sample[stage1_features]

        X1_scaled = scaler.transform(X1)

        stage1_model = stage1_bundle["model"]
        threshold = stage1_bundle["threshold"]

        prob = stage1_model.predict_proba(X1_scaled)[0][1]
        
        prediction = int(prob >= threshold)

        confidence = round(prob * 100, 2)

        
        # BENIGN
        if prediction == 0:

            cursor.execute(
                """
                INSERT INTO analysis_logs
                (
                    timestamp,
                    status,
                    attack_type,
                    threat_level,
                    confidence
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "Benign",
                    "None",
                    "Low",
                    confidence
                )
            )

            conn.commit()

            return jsonify({
                "success": True,
                "status": "Benign",
                "attack_type": "None",
                "detection_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "threat_level": "Low",
                "recommendations": [
                    "No malicious activity detected",
                    "Continue monitoring traffic"
                ]
            })

        
        # STAGE 2
        stage2_features = stage2_bundle["features"]

        X2 = sample[stage2_features]
        stage2_model = stage2_bundle["model"]

        attack_encoded = stage2_model.predict(X2)

        probs = stage2_model.predict_proba(X2)[0]

        
        attack_type = stage2_bundle["label_encoder"].inverse_transform(
            attack_encoded
        )[0]

        # SHAP EXPLANATION

        explainer = shap.TreeExplainer(stage2_model)

        shap_values = explainer.shap_values(X2)

        feature_names = stage2_features

        if isinstance(shap_values, np.ndarray):

            if len(shap_values.shape) == 3:

                predicted_class = attack_encoded[0]

                current_shap = np.abs(
                    shap_values[0, :, predicted_class]
                )

            else:

                current_shap = np.abs(shap_values[0])

        else:

            predicted_class = attack_encoded[0]

            current_shap = np.abs(
                shap_values[predicted_class][0]
            )

        top_indices = np.argsort(current_shap)[::-1][:3]
        
        top_features = []

        for idx in top_indices:

            top_features.append({
                "feature": feature_descriptions.get(
                    feature_names[idx],
                    feature_names[idx]
                ),
                "importance": round(float(current_shap[idx]), 4)
        })

       
        
        # LIME
        np.random.seed(42)
        random.seed(42)

        exp = lime_explainer.explain_instance(
            X2.values[0],
            stage2_model.predict_proba,
            num_features=3,
            num_samples=50000

        )

        lime_features = []

        for feature, weight in exp.as_list():

            clean_feature = feature

            for real_name, display_name in feature_descriptions.items():
                clean_feature = clean_feature.replace(
                    real_name,
                    display_name
                )

            
            lime_features.append({
                "feature": clean_feature,
                "weight": round(float(weight), 6)
            })

        
        recommendations_map = {
            "DDoS": [
                "Enable DDoS protection",
                "Rate limit incoming traffic",
                "Monitor network load"
            ],

            "DoS": [
                "Block suspicious sources",
                "Enable firewall filtering",
                "Monitor traffic spikes"
            ],

            "Brute Force": [
                "Enable account lockout",
                "Use strong passwords",
                "Enable MFA"
            ],

            "Botnet / Mirai": [
                "Isolate infected devices",
                "Update IoT firmware",
                "Block C2 traffic"
            ],

            "Reconnaissance": [
                "Block scanners",
                "Disable unused services",
                "Monitor port scans"
            ],

            "Spoofing / MITM": [
                "Use encrypted protocols",
                "Enable ARP protection",
                "Validate certificates"
            ],

            "Web Attacks": [
                "Enable WAF",
                "Patch web applications",
                "Validate user inputs"
            ]
        }

                
        cursor.execute(
            """
            INSERT INTO analysis_logs
            (
                timestamp,
                status,
                attack_type,
                threat_level,
                confidence
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "Malicious",
                attack_type,
                "High",
                confidence
            )
        )

        conn.commit()

        return jsonify({
            "success": True,
            "status": "Malicious",
            "attack_type": attack_type,
            "detection_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "threat_level": "High",
            "top_features": top_features,
            "lime_features": lime_features,
            "recommendations": recommendations_map.get(
                attack_type,
                ["Investigate traffic"]
            )
        })

    except Exception as e:

        return jsonify({
            "success": False,
            "message": str(e)
        })


if __name__ == "__main__":
    app.run()