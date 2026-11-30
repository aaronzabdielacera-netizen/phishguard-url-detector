"""
Backend API Server for Phishing URL Detection & Classification
Project: Detection and Classification of Phishing URLs Using Machine Learning Techniques
Standalone Cyber Intelligence System
"""

import os
import re
import json
import joblib
import pandas as pd
import numpy as np
from flask import Flask, request, jsonify, send_from_directory
from feature_extractor import extract_features

app = Flask(__name__, static_folder=None)   # files are served only through PUBLIC_FILES below

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, 'phishing_model.joblib')
METADATA_PATH = os.path.join(BASE_DIR, 'model_metadata.json')
# Only these files are served to the browser (source code, model and data stay private)
PUBLIC_FILES = {'index.html', 'app.js', 'styles.css'}

# Load trained Decision Tree model & metadata
model = None
metadata = {}

def load_system_assets():
    global model, metadata
    if os.path.exists(MODEL_PATH):
        try:
            model = joblib.load(MODEL_PATH)
            print("Successfully loaded Scikit-Learn model.")
        except Exception as e:
            model = None
            print("=" * 70)
            print(f"ERROR loading model: {e}")
            print("Run app.py with the same Python environment that trained the model,")
            print("for example: venv\\Scripts\\python app.py")
            print("=" * 70)
    if os.path.exists(METADATA_PATH):
        try:
            with open(METADATA_PATH, 'r', encoding='utf-8') as f:
                metadata = json.load(f)
            print("Successfully loaded model metadata.")
        except Exception as e:
            print(f"Error loading metadata: {e}")

load_system_assets()
if model is None:
    print("WARNING: no model loaded - every scan will return an error until this is fixed.")

def calculate_risk_level(prob_phish, risk_factors_count):
    """Calculate categorical risk level and badge colors"""
    if prob_phish >= 0.80 or risk_factors_count >= 4:
        return {'level': 'Critical Risk', 'severity': 'critical', 'badge': '🔴 Phishing URL Detected', 'action': 'Block immediately. High malicious probability.'}
    elif prob_phish >= 0.50 or risk_factors_count >= 2:
        return {'level': 'High Risk', 'severity': 'high', 'badge': '🔴 Suspicious / Likely Phishing', 'action': 'Exercise extreme caution. Do not enter credentials.'}
    elif prob_phish >= 0.25 or risk_factors_count == 1:
        return {'level': 'Medium Risk', 'severity': 'medium', 'badge': '🟡 Suspicious Elements', 'action': 'Verify sender and destination domain before proceeding.'}
    else:
        return {'level': 'Low Risk', 'severity': 'safe', 'badge': '🟢 Legitimate URL', 'action': 'Characteristics match standard legitimate web destinations.'}

@app.route('/')
def index():
    return send_from_directory(BASE_DIR, 'index.html')

@app.route('/<path:path>')
def static_proxy(path):
    if path in PUBLIC_FILES:
        return send_from_directory(BASE_DIR, path)
    return jsonify({'error': 'Not found.'}), 404

def get_domain_part(url):
    """Reduce a URL to its host name only (no scheme, credentials, port, path, query or fragment)."""
    rest = re.sub(r'^(?:https?|ftp)://', '', url.strip(), flags=re.I)
    host = re.split(r'[/?#\\]', rest, maxsplit=1)[0]   # cut at the first / ? # or backslash
    host = host.rsplit('@', 1)[-1]                      # drop user:password@
    if host.startswith('['):                            # IPv6 literal such as [::1]:8080
        host = host.split(']', 1)[0] + ']'
    else:
        host = host.split(':', 1)[0]                    # drop :port
    return host.strip().rstrip('.')

class InvalidURLError(ValueError):
    pass

class ModelUnavailableError(RuntimeError):
    pass

def score_url(url):
    """Run passive feature extraction and unified model scoring for a URL."""
    domain_only = get_domain_part(url)
    if not domain_only or ' ' in domain_only or ('.' not in domain_only and ':' not in domain_only):
        raise InvalidURLError('Please enter a URL with a valid domain name, for example example.com.')
    try:
        features = extract_features(url)                 # explanations shown to the user
        vector_features = extract_features(domain_only)  # input for the model
    except ValueError:
        raise InvalidURLError('The URL could not be read. Please check its format.')
    uci_dict = vector_features['phiusiil_vector']
    active_dict = uci_dict
    feature_order = metadata.get('feature_names', list(active_dict.keys()))
    vector = [active_dict.get(feat, 0) for feat in feature_order]
    X_input = pd.DataFrame([vector], columns=feature_order)

    risk_count = len(features['risk_factors'])
    if model is None:
        raise ModelUnavailableError('The model is not loaded. Check the terminal running app.py for the error message.')
    try:
        prob_distribution = model.predict_proba(X_input)[0]
    except Exception as e:
        print(f"Prediction error: {e}")
        raise ModelUnavailableError('The model could not score this URL. Check the terminal running app.py for the error message.')
    prob_phish = float(prob_distribution[0])
    prob_legit = float(prob_distribution[1])

    is_phishing = (prob_phish >= 0.50)
    confidence = prob_phish if is_phishing else prob_legit
    risk_info = calculate_risk_level(prob_phish, 0)
    return features, uci_dict, prob_phish, prob_legit, is_phishing, confidence, risk_count, risk_info

@app.route('/api/predict', methods=['POST'])
def predict():
    data = request.get_json(force=True, silent=True)
    url = data.get('url', '') if isinstance(data, dict) else ''
    if not isinstance(url, str) or not url.strip():
        return jsonify({'error': 'Please provide a valid URL string.'}), 400
    url = url.strip()

    try:
        features, uci_dict, prob_phish, prob_legit, is_phishing, confidence, _, risk_info = score_url(url)
    except InvalidURLError as e:
        return jsonify({'error': str(e)}), 400
    except ModelUnavailableError as e:
        return jsonify({'error': str(e)}), 503
    confidence_pct = round(confidence * 100, 1)

    result = {
        'url': url,
        'classification': 'Phishing / Malicious' if is_phishing else 'Legitimate / Safe',
        'is_phishing': is_phishing,
        'badge': risk_info['badge'],
        'risk_level': risk_info['level'],
        'severity': risk_info['severity'],
        'recommended_action': risk_info['action'],
        'confidence_percentage': confidence_pct,
        'probability_phishing': round(prob_phish * 100, 1),
        'probability_legitimate': round(prob_legit * 100, 1),
        'model_used': metadata.get('champion_model', 'Decision Tree'),
        'risk_factors': features['risk_factors'],
        'safe_factors': features['safe_factors'],
        'lexical_metrics': features['lexical_metrics'],
        'uci_features': uci_dict
    }

    return jsonify(result)

@app.route('/api/batch', methods=['POST'])
def batch_predict():
    data = request.get_json(force=True, silent=True)
    urls = data.get('urls', []) if isinstance(data, dict) else []
    if not urls or not isinstance(urls, list):
        return jsonify({'error': 'Please provide an array of URLs.'}), 400

    results = []
    for u in urls[:50]: # limit to 50 for safety
        if not isinstance(u, str) or not u.strip():
            continue
        u = u.strip()
        try:
            _, _, prob_phish, _, is_phishing, confidence, risk_count, risk_info = score_url(u)
        except InvalidURLError as e:
            results.append({'url': u, 'error': str(e)})
            continue
        except ModelUnavailableError as e:
            return jsonify({'error': str(e)}), 503

        results.append({
            'url': u,
            'classification': 'Phishing / Malicious' if is_phishing else 'Legitimate / Safe',
            'is_phishing': is_phishing,
            'confidence_percentage': round(confidence * 100, 1),
            'probability_phishing': round(prob_phish * 100, 1),
            'risk_level': risk_info['level'],
            'severity': risk_info['severity'],
            'risk_count': risk_count
        })

    return jsonify({'total': len(results), 'results': results})

@app.route('/api/metrics', methods=['GET'])
def get_metrics():
    return jsonify(metadata)

if __name__ == '__main__':
    print("Starting Flask API on http://127.0.0.1:5000")
    app.run(host='127.0.0.1', port=5000, debug=False)
