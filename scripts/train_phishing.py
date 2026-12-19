"""Train the phishing URL model used by MOD-05 (SDD 3.5: Logistic Regression, target F1 > 0.92).

Data: "Phishing Site URLs" (Kaggle, taruntiwarihp, 549,346 URLs labelled good/bad), downloaded
without a login and saved in datasets/phishing/. Both classes contain full URLs with paths, so the
model cannot cheat by learning "has a path = phishing" (a problem found in other public lists).
The scheme (http/https) and "www." are removed before training (modules/phishing.url_text).

Model: TF-IDF of character 1-6 grams and word 1-2 grams of the URL, optionally with 24 lexical
features (length, sub-domains, keywords, entropy, ...), and a Logistic Regression trained with
stochastic gradient descent (scikit-learn SGDClassifier, log loss = logistic regression).

Honest evaluation:
* train / test are split by WEBSITE (registered domain): no website is in both parts.
* the settings (lexical features yes/no, regularisation, threshold) are chosen on a validation
  part of the training data; the test part is used once, at the end.
* external check: the final model is also tested on PhiUSIIL (2024), a different dataset.

Run:  python scripts/train_phishing.py      (about 10-15 minutes, needs about 3 GB free memory)
Output: models/phishing_model.joblib and reports/phishing_results.json
"""
from __future__ import annotations

import json
import sys
import time
import zipfile
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import requests
from sklearn.feature_extraction.text import TfidfTransformer
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score, recall_score,
                             roc_auc_score)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from modules.phishing import (CHAR_HASH, CHAR_NGRAMS, FEATURE_NAMES, FREE_HOSTING, MODEL_PATH,  # noqa: E402
                              WORD_HASH, WORD_NGRAMS, PhishingError, build_matrix, lexical_features,
                              is_trusted, ngram_counts, parse_url, registered_domain)

DATA_DIR = ROOT / "datasets" / "phishing"
REPORT_PATH = ROOT / "reports" / "phishing_results.json"
SOURCES = {
    "phishing_site_urls": ("https://www.kaggle.com/api/v1/datasets/download/taruntiwarihp/phishing-site-urls",
                           "phishing_site_urls.csv"),
    "phiusiil": ("https://www.kaggle.com/api/v1/datasets/download/ndarvind/phiusiil-phishing-url-dataset",
                 "PhiUSIIL_Phishing_URL_Dataset.csv"),
}
SEED = 42
ALPHAS = (2e-7, 5e-8, 2e-8, 1e-8)                  # regularisation strength (alpha = 1 / (C * n_samples))
THRESHOLDS = np.round(np.arange(0.30, 0.71, 0.05), 2)

# Hand-written URLs that were never in the data: a quick check that the model behaves sensibly
SANITY_URLS = {
    "https://www.google.com/search?q=network+security": 0,
    "https://github.com/shiza-74/NeuralNova": 0,
    "https://www.iub.edu.pk/": 0,
    "https://en.wikipedia.org/wiki/Intrusion_detection_system": 0,
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ": 0,
    "https://stackoverflow.com/questions/tagged/python": 0,
    "https://www.daraz.pk/products/wireless-mouse-i123456.html": 0,
    "https://outlook.office.com/mail/inbox": 0,
    "http://paypal.com.account-verify-login.xyz/signin/": 1,
    "http://192.168.12.45/secure/bank/login.php": 1,
    "https://appleid.apple.com-unlock-account.support/verify": 1,
    "http://secure-login-microsoft365.web.app/office/auth": 1,
    "http://meezan-bank-online-verify.com/update/account": 1,
    "https://metamask-wallet-restore.godaddysites.com/": 1,
    "http://bit.ly-secure.verify-acc0unt.info/login?user=": 1,
    "http://www.netflix-billing-update.co/payment/confirm.html": 1,
}


def download(name: str) -> Path:
    url, csv_name = SOURCES[name]
    csv_path = DATA_DIR / csv_name
    if csv_path.exists():
        return csv_path
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    zip_path = DATA_DIR / f"{name}.zip"
    print(f"Downloading {name} ...")
    with requests.get(url, stream=True, timeout=60) as r:
        r.raise_for_status()
        with open(zip_path, "wb") as f:
            for chunk in r.iter_content(1 << 20):
                f.write(chunk)
    with zipfile.ZipFile(zip_path) as z:
        z.extract(csv_name, DATA_DIR)
    zip_path.unlink()
    return csv_path


def prepare(urls, labels, source: str) -> tuple[pd.DataFrame, dict]:
    rows = []
    for url, label in zip(pd.Series(urls).astype(str), labels):
        try:
            p = parse_url(url)
        except PhishingError:
            continue
        group = p.host if any(p.host.endswith("." + d) for d in FREE_HOSTING) else registered_domain(p.host)
        rows.append((p, p.text, int(label), group, source))
    df = pd.DataFrame(rows, columns=["parsed", "text", "label", "group", "source"])
    # the same normalised URL with both labels is noise: drop it; then drop duplicates
    conflict = df.groupby("text")["label"].transform("nunique") > 1
    df = df[~conflict].drop_duplicates("text").reset_index(drop=True)
    return df, {"loaded": int(len(urls)), "valid": int(len(rows)), "conflicting_removed": int(conflict.sum()),
                "used": int(len(df)), "phishing": int(df.label.sum()), "safe": int((df.label == 0).sum())}


def metrics(y, prob, threshold) -> dict:
    pred = (prob >= threshold).astype(int)
    return {"accuracy": round(accuracy_score(y, pred), 6), "precision": round(precision_score(y, pred), 6),
            "recall": round(recall_score(y, pred), 6), "f1": round(f1_score(y, pred), 6),
            "roc_auc": round(roc_auc_score(y, prob), 6), "samples": int(len(y)),
            "confusion_matrix": confusion_matrix(y, pred).tolist()}


def fit(part: pd.DataFrame, use_lexical: bool, alpha: float):
    tfidf = TfidfTransformer(sublinear_tf=True).fit(ngram_counts(list(part["text"])))
    scaler = None
    if use_lexical:
        scaler = StandardScaler().fit(np.asarray([lexical_features(p) for p in part["parsed"]]))
    classifier = SGDClassifier(loss="log_loss", alpha=alpha, max_iter=40, tol=None, random_state=SEED)
    classifier.fit(build_matrix(list(part["parsed"]), tfidf, scaler), part["label"].values)
    return tfidf, scaler, classifier


def predict(model, parsed) -> np.ndarray:
    tfidf, scaler, classifier = model
    return classifier.predict_proba(build_matrix(list(parsed), tfidf, scaler))[:, 1]


def main():
    t0 = time.time()
    raw = pd.read_csv(download("phishing_site_urls"))
    df, data_info = prepare(raw["URL"], (raw["Label"] == "bad").astype(int), "PhishingSiteURLs")
    print(f"{data_info['loaded']} URLs loaded, {data_info['used']} unique used "
          f"({data_info['phishing']} phishing, {data_info['safe']} safe)")

    outer = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=SEED)
    train_idx, test_idx = next(outer.split(df, groups=df["group"]))
    train, test = df.iloc[train_idx], df.iloc[test_idx]
    inner = GroupShuffleSplit(n_splits=1, test_size=0.15, random_state=SEED)
    fit_idx, val_idx = next(inner.split(train, groups=train["group"]))
    fit_part, val_part = train.iloc[fit_idx], train.iloc[val_idx]

    print("Choosing settings on the validation part (the test part is not used here):")
    trials = []
    for use_lexical in (False, True):
        for alpha in ALPHAS:
            prob = predict(fit(fit_part, use_lexical, alpha), val_part["parsed"])
            y = val_part["label"].values
            f1, threshold = max((f1_score(y, prob >= t), float(t)) for t in THRESHOLDS)
            trials.append({"lexical_features": use_lexical, "alpha": alpha, "threshold": threshold,
                           "validation_f1": round(f1, 6)})
            print(f"  lexical={str(use_lexical):<5} alpha={alpha:<7g} best threshold {threshold:.2f} "
                  f"validation F1 {f1:.4f}")
    best = max(trials, key=lambda t: t["validation_f1"])

    model = fit(train, best["lexical_features"], best["alpha"])
    tfidf, scaler, classifier = model
    threshold = best["threshold"]
    prob = predict(model, test["parsed"])
    results = {"model": "Logistic Regression (SGD, log loss) on TF-IDF char 1-6 + word 1-2 grams"
                        + (" + 24 lexical features" if best["lexical_features"] else ""),
               "settings": best, "test": metrics(test["label"].values, prob, threshold), "validation_trials": trials}

    # the complete detector also trusts the official domains in TRUSTED_DOMAINS (a fixed list, not tuned)
    trusted = np.array([is_trusted(p) for p in test["parsed"]])
    results["test_with_allowlist"] = metrics(test["label"].values, np.where(trusted, 0.0, prob), threshold)
    results["test_with_allowlist"]["urls_on_allowlist"] = int(trusted.sum())

    # external check on a different dataset (never used for training or for choosing settings)
    try:
        phi = pd.read_csv(download("phiusiil"), usecols=["URL", "label"], encoding="utf-8-sig")
        ext, _ = prepare(phi["URL"], 1 - phi["label"], "PhiUSIIL")   # PhiUSIIL: label 1 = legitimate
        results["external_phiusiil"] = metrics(ext["label"].values, predict(model, ext["parsed"]), threshold)
    except Exception as exc:  # noqa: BLE001  the external check is optional (needs a second download)
        results["external_phiusiil"] = {"error": str(exc)}

    sanity_urls = list(SANITY_URLS)
    sanity_prob = predict(model, [parse_url(u) for u in sanity_urls])
    results["sanity_check"] = [{"url": u, "expected": "Phishing" if SANITY_URLS[u] else "Safe",
                                "phishing_probability": round(float(p), 4),
                                "correct": bool((p >= threshold) == bool(SANITY_URLS[u])),
                                "allowlisted": is_trusted(parse_url(u))}
                               for u, p in zip(sanity_urls, sanity_prob)]
    results["data"] = {**data_info, "train": int(len(train)), "test": int(len(test)),
                       "dataset": "Phishing Site URLs (Kaggle: taruntiwarihp/phishing-site-urls)",
                       "split": "by website (registered domain): 80% train / 20% test, seed 42; "
                                "15% of train used as validation for choosing settings"}
    results["features"] = {"char_ngrams": list(CHAR_NGRAMS), "char_hash": CHAR_HASH,
                           "word_ngrams": list(WORD_NGRAMS), "word_hash": WORD_HASH,
                           "lexical": FEATURE_NAMES if best["lexical_features"] else []}
    results["training_seconds"] = round(time.time() - t0)

    import sklearn
    joblib.dump({"tfidf": tfidf, "lexical_scaler": scaler, "classifier": classifier, "threshold": threshold,
                 "meta": {"sklearn": sklearn.__version__, "settings": best, "f1": results["test"]["f1"]}},
                MODEL_PATH, compress=3)
    REPORT_PATH.write_text(json.dumps(results, indent=2))

    t = results["test"]
    print(f"\nTest ({t['samples']} URLs of websites never seen in training):")
    print(f"  accuracy {t['accuracy']:.4f}  precision {t['precision']:.4f}  recall {t['recall']:.4f}  "
          f"F1 {t['f1']:.4f}  ROC-AUC {t['roc_auc']:.4f}")
    ext = results["external_phiusiil"]
    if "f1" in ext:
        print(f"External check on PhiUSIIL: accuracy {ext['accuracy']:.4f}  F1 {ext['f1']:.4f}")
    w = results["test_with_allowlist"]
    print(f"  with the allowlist of official domains: F1 {w['f1']:.4f}  precision {w['precision']:.4f}")
    ok = sum(s["correct"] for s in results["sanity_check"])
    ok_all = sum(s["correct"] or (s["allowlisted"] and s["expected"] == "Safe") for s in results["sanity_check"])
    print(f"Hand-written URLs correct: model {ok}/{len(SANITY_URLS)}, with allowlist {ok_all}/{len(SANITY_URLS)}")
    print(f"Saved {MODEL_PATH.name} ({MODEL_PATH.stat().st_size / 1e6:.1f} MB) and {REPORT_PATH.name}")
    print("PHISHING TRAINING OK" if t["f1"] > 0.92 else "WARNING: F1 is below the 0.92 target in SDD 3.5")


if __name__ == "__main__":
    main()
