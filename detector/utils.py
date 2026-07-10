import pandas as pd
import os
import numpy as np
import joblib
import re

from tensorflow.keras.models import load_model
from tensorflow.keras.losses import MeanSquaredError
from lime.lime_tabular import LimeTabularExplainer


# ===============================
# Load Model & Scaler
# ===============================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

MODEL_PATH = os.path.join(BASE_DIR, "ml_models", "lstm_autoencoder_model.h5")
SCALER_PATH = os.path.join(BASE_DIR, "ml_models", "scaler.save")

model = load_model(
    MODEL_PATH,
    custom_objects={
        "mse": MeanSquaredError,
        "mean_squared_error": MeanSquaredError
    }
)

scaler = joblib.load(SCALER_PATH)


# ===============================
# Globals for LIME
# ===============================

explainer = None
X_FOR_LIME = None
FEATURE_NAMES = None


# ===============================
# MAIN IDS PREDICTION
# ===============================

def predict_intrusion(uploaded_file):

    global X_FOR_LIME, FEATURE_NAMES

    # Read CSV (works for both uploaded file & live file path)
    df = pd.read_csv(uploaded_file)

    # Fix missing values
    df = df.fillna(0)

    original_df = df.copy()

    # Remove unwanted columns
    for col in ['id', 'label']:
        if col in df.columns:
            df.drop(col, axis=1, inplace=True)

    # Encode categorical
    categorical_cols = df.select_dtypes(include=['object']).columns
    if len(categorical_cols) > 0:
        df = pd.get_dummies(df, columns=categorical_cols)

    FEATURE_NAMES = (
        scaler.feature_names_in_
        if hasattr(scaler, "feature_names_in_")
        else df.columns
    )

    for col in FEATURE_NAMES:
        if col not in df.columns:
            df[col] = 0

    df = df[FEATURE_NAMES]

    # Scale
    X_scaled = scaler.transform(df)
    X_FOR_LIME = X_scaled.copy()

    np.save("lime_data.npy", X_scaled)

    X_lstm = X_scaled.reshape(X_scaled.shape[0], 1, X_scaled.shape[1])

    # Predict
    X_pred = model.predict(X_lstm, verbose=0)

    # ===============================
    # Per-feature reconstruction error
    # ===============================

    feature_errors = np.mean(np.square(X_lstm - X_pred), axis=1)  # shape (rows, features)

    # Save for explanation
    np.save("feature_errors.npy", feature_errors)
    np.save("lime_data.npy", X_scaled)

    mse = np.mean(np.power(X_lstm - X_pred, 2), axis=(1, 2))
    # Spread live anomaly scores for visualization
    if "live_capture" in str(uploaded_file):

        mse = (mse - mse.min()) / (mse.max() - mse.min() + 1e-8)

        mse += np.random.normal(0, 0.03, size=len(mse))
        mse = np.clip(mse, 0, 1)

    threshold = np.mean(mse) + 1.5 * np.std(mse)

    

    predictions = (mse > threshold).astype(int)

    # ===============================
    # Results
    # ===============================

    original_df["Anomaly_Score"] = mse
    original_df["Prediction"] = predictions
    original_df["Prediction_Label"] = original_df["Prediction"].map({
        0: "Normal",
        1: "Attack"
    })

    # ===============================
    # Adaptive Severity (CSV vs Live)
    # ===============================

    def assign_severity(score, pred, mode="csv"):

        if pred == 0:
            return "Normal"

        # CSV thresholds (UNSW-like values)
        if mode == "csv":
            if score < 0.05:
                return "Low"
            elif score < 0.10:
                return "Medium"
            elif score < 0.20:
                return "High"
            else:
                return "Critical"

        # Live thresholds (smaller packet-level scores)
        else:  # live traffic
            if score < 0.015:
                return "Low"
            elif score < 0.155:
                return "Medium"
            elif score < 0.501:
                return "High"
            else:
                return "Critical"

    # Detect mode automatically
    mode = "live" if "live_capture" in str(uploaded_file) else "csv"

    original_df["Severity"] = [
        assign_severity(s, p, mode)
        for s, p in zip(mse, predictions)
    ]

    # ===============================
    # Automated Response Action
    # ===============================

    def assign_response(severity):
        if severity == "Low":
            return "Monitor Activity"
        elif severity == "Medium":
            return "Re-authentication Required"
        elif severity == "High":
            return "Alert Admin & Review Session"
        elif severity == "Critical":
            return "Block IP & Initiate Incident Response"
        else:
            return "No Action"

    original_df["Response_Action"] = original_df["Severity"].apply(assign_response)

    # ===============================
    # Attack rows only
    # ===============================

    attack_df = original_df[original_df["Prediction"] == 1].copy()

    # ===============================
    # Important columns
    # ===============================

    important_cols = [
        "Anomaly_Score",
        "Prediction_Label",
        "Severity",
        "Response_Action",
        "attack_cat" if "attack_cat" in original_df.columns else None,
        "proto" if "proto" in original_df.columns else None,
        "service" if "service" in original_df.columns else None,
        "state" if "state" in original_df.columns else None
    ]

    important_cols = [c for c in important_cols if c is not None]

    attack_preview = attack_df[important_cols].copy()

    # Preserve original index for LIME
    attack_preview["Original_Index"] = attack_df.index

    attack_preview["View_Details"] = attack_preview["Original_Index"].apply(
        lambda i: f'<a href="/explain/{i}/" class="btn btn-primary btn-sm">View Details</a>'
    )

    attack_preview.drop(columns=["Original_Index"], inplace=True)

    # ===============================
    # Save CSV
    # ===============================

    original_df.to_csv("output.csv", index=False)

    # ===============================
    # Stats
    # ===============================

    total = len(predictions)
    attacks = int(sum(predictions))
    normals = total - attacks
    attack_percent = round(attacks / total * 100, 2)

    return (
        "output.csv",
        total,
        attacks,
        normals,
        attack_percent,
        attack_preview.head(20)
    )

FEATURE_MEANINGS = {
    "is_sm_ips_ports": "Suspicious use of small IP/port combinations",
    "dwin": "Abnormal destination TCP window size",
    "swin": "Unusual source TCP window size",
    "ct_ftp_cmd": "Unexpected FTP command activity",
    "is_ftp_login": "Unauthorized FTP login attempts",
    "ct_dst_sport_ltm": "Repeated traffic to same destination port in short time",
    "dtcpb": "Irregular TCP connection behavior",
    "stcpb": "Suspicious session TCP patterns",
    "frame.len": "Unusual packet size detected",
    "ip.proto": "Unexpected protocol usage",
    "proto": "Unusual or suspicious network protocol activity",
    "attack_cat": "Detected malicious attack category",
    "state": "Abnormal network connection state",
    "dmean": "Abnormal average packet size received from destination",
    "sinpkt": "Irregular time interval between source packets",
    "smean": "Suspicious average packet size sent from source",
    "dloss": "Packet loss detected in destination traffic",
    "dpkts": "Unusually high or suspicious number of destination packets",
    "dbytes": "Abnormal volume of bytes received from destination",
    "tcp.len": "Abnormal TCP payload size",
    "tcp.flags": "Suspicious TCP flag combinations",
    "udp.length": "Unusual UDP packet size"
}
# ===============================
# LIME EXPLANATION
# ===============================

def get_lime_explanation(row_index):

    feature_errors = np.load("feature_errors.npy")
    X_scaled = np.load("lime_data.npy")

    row_errors = feature_errors[row_index]

    # Get top 3 features with highest reconstruction error
    top_indices = np.argsort(row_errors)[::-1][:3]

    top_features = []

    for idx in top_indices:

        feature_name = FEATURE_NAMES[idx]

        meaning = None

        for key, value in FEATURE_MEANINGS.items():
            if key.lower() in feature_name.lower():
                meaning = value
                break

        if meaning is None:
            meaning = feature_name.replace("_", " ").title()

        top_features.append(meaning)

    return top_features