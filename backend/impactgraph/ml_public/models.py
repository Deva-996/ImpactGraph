"""Isolation Forest (benign training flows only) and Random Forest (actual UNSW-NB15 attack categories) on the official partition.

Hyper-parameters are fixed a priori (no tuning on the test partition). The held-out test partition is used only by ``evaluate``.
Models are saved separately from the synthetic-campus models.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support, roc_auc_score

from impactgraph.integrity import verify_digest, write_digest
from . import unsw
from .preprocess import UnswPreprocessor
from .unsw import CATEGORIES, NORMAL, Flows

MODEL_VERSION = 1
DEFAULT_CONTAMINATION = 0.05
RF_PARAMS = dict(n_estimators=100, min_samples_leaf=2, class_weight="balanced_subsample")
IF_PARAMS = dict(n_estimators=150)


def model_dir() -> Path:
    return Path(os.environ.get("IMPACTGRAPH_PUBLIC_MODEL_DIR") or Path(__file__).resolve().parents[2] / "model_store" / "unsw_nb15")


def _score_if(iso, Z):
    return -iso.score_samples(Z), iso.predict(Z) == -1


def _bin_metrics(is_attack, flag, score):
    p, r, f, _ = precision_recall_fscore_support(is_attack, flag, average="binary", zero_division=0)
    return {"precision": float(p), "recall": float(r), "f1": float(f), "roc_auc": float(roc_auc_score(is_attack, score)),
            "false_positive_rate": float(flag[~is_attack].mean()), "flagged_fraction": float(flag.mean()),
            "n_normal": int((~is_attack).sum()), "n_attack": int(is_attack.sum())}


def _evaluate_rows(iso, rf, Z_if, X_rf, y_cat):
    is_attack = y_cat != NORMAL
    flag_score, flag = _score_if(iso, Z_if)
    iso_m = _bin_metrics(is_attack, flag, flag_score)
    iso_m["detection_rate_by_category"] = {c: float(flag[y_cat == c].mean()) for c in CATEGORIES if c != NORMAL and (y_cat == c).any()}
    P = rf.predict_proba(X_rf)
    cls = [str(c) for c in rf.classes_]
    pred = np.array(cls, dtype=object)[P.argmax(1)]
    pr, rc, f1, sup = precision_recall_fscore_support(y_cat, pred, labels=CATEGORIES, zero_division=0)
    cm = confusion_matrix(y_cat, pred, labels=CATEGORIES)
    onehot = np.array([[1 if y == c else 0 for c in cls] for y in y_cat])
    present = [i for i, c in enumerate(cls) if 0 < onehot[:, i].sum() < len(y_cat)]
    auc_pc = {cls[i]: float(roc_auc_score(onehot[:, i], P[:, i])) for i in present}
    pw = precision_recall_fscore_support(y_cat, pred, labels=CATEGORIES, average="weighted", zero_division=0)
    attack_score = 1.0 - P[:, cls.index(NORMAL)]
    rf_flag = pred != NORMAL
    rf_m = {"accuracy": float((pred == y_cat).mean()), "macro_f1": float(np.mean(f1)), "weighted_f1": float(pw[2]),
            "macro_roc_auc_ovr": float(np.mean(list(auc_pc.values()))), "roc_auc_ovr_by_category": auc_pc,
            "per_category": {c: {"precision": float(pr[i]), "recall": float(rc[i]), "f1": float(f1[i]), "support": int(sup[i])} for i, c in enumerate(CATEGORIES)},
            "confusion_matrix": {"labels": CATEGORIES, "rows_true_cols_predicted": cm.tolist()},
            "binary_attack_vs_normal": _bin_metrics(is_attack, rf_flag, attack_score)}
    return iso_m, rf_m


def train_models(seed: int = 1234, contamination: float = DEFAULT_CONTAMINATION, save: bool = True, verify_checksums: bool = True) -> dict:
    if not 0 < contamination <= 0.5:
        raise ValueError("contamination must be in (0, 0.5]")
    files = unsw.verify_files(with_checksums=verify_checksums)
    for k in ("train", "test"):
        if not files[k]["present"]:
            raise unsw.DataError(f"UNSW-NB15 {k} file missing in {unsw.data_dir()}")
        if verify_checksums and not files[k]["matches_recorded"]:
            raise unsw.DataError(f"{files[k]['file']} does not match the recorded SHA-256; refusing to train on an unverified file")
    t_load = time.perf_counter()
    tr, te = unsw.load_split("train"), unsw.load_split("test")
    load_s = time.perf_counter() - t_load
    benign = tr.subset(np.nonzero(tr.label == 0)[0])
    # --- preprocessing: each model's transformer is fitted on ITS OWN training rows only
    pre_if = UnswPreprocessor().fit(benign)
    pre_rf = UnswPreprocessor().fit(tr)
    # --- Isolation Forest on benign training flows only
    t0 = time.perf_counter()
    iso = IsolationForest(contamination=contamination, random_state=seed, n_jobs=-1, **IF_PARAMS).fit(pre_if.transform(benign))
    if_train_s = time.perf_counter() - t0
    # --- Random Forest on the real attack categories (all training flows)
    t0 = time.perf_counter()
    Xtr = pre_rf.transform(tr)
    rf = RandomForestClassifier(random_state=seed, n_jobs=-1, **RF_PARAMS).fit(Xtr, tr.category.astype(str))
    rf_train_s = time.perf_counter() - t0
    # --- held-out evaluation (test partition is never used above)
    Zte, Xte = pre_if.transform(te), pre_rf.transform(te)
    t0 = time.perf_counter(); _score_if(iso, Zte); if_inf_s = time.perf_counter() - t0
    t0 = time.perf_counter(); rf.predict_proba(Xte); rf_inf_s = time.perf_counter() - t0
    iso_m, rf_m = _evaluate_rows(iso, rf, Zte, Xte, te.category)
    # --- leakage check: same evaluation after removing test rows whose exact feature vector also occurs in training
    train_fp = set(tr.fingerprints)
    keep = np.array([f not in train_fp for f in te.fingerprints])
    dup_n = int((~keep).sum())
    iso_d, rf_d = _evaluate_rows(iso, rf, Zte[keep], Xte[keep], te.category[keep])
    ctr = lambda y: {c: int((y == c).sum()) for c in CATEGORIES}
    meta = {
        "version": MODEL_VERSION, "trained_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "seed": seed, "contamination": contamination,
        "sklearn_version": sklearn.__version__,
        "provenance": {"dataset": "UNSW-NB15 (official training-set / testing-set partition, used in full; no sampling)", "source": unsw.SOURCE,
                       "download_date_recorded": unsw.RECORDED_DOWNLOAD_DATE, "files": files, "synthetic": False,
                       "note": "Public-dataset models. Separate from the synthetic-campus models; metrics are on UNSW-NB15's own held-out testing set "
                               "and say nothing about the RVCE campus. CICIDS2017 was NOT used."},
        "dataset": {"train_rows": len(tr), "test_rows": len(te), "train_class_counts": ctr(tr.category), "test_class_counts": ctr(te.category),
                    "benign_train_rows_for_isolation_forest": len(benign), "raw_feature_columns": len(unsw.RAW_FEATURES),
                    "excluded_a_priori": list(unsw.DROPPED), "numeric_features_used": len(unsw.NUMERIC), "categorical_features_used": list(unsw.CATEGORICAL),
                    "encoded_feature_count_random_forest": len(pre_rf.feature_names), "encoded_feature_count_isolation_forest": len(pre_if.feature_names),
                    "missing_values_train": int((~np.isfinite(tr.numeric)).sum()), "missing_values_test": int((~np.isfinite(te.numeric)).sum()),
                    "test_only_category_values": {c: sorted(set(te.categorical[:, k]) - set(tr.categorical[:, k])) for k, c in enumerate(unsw.CATEGORICAL)},
                    "test_rows_duplicated_in_train": dup_n, "sampling": "none (full official partition)"},
        "preprocessing": {"random_forest": pre_rf.describe(), "isolation_forest": pre_if.describe()},
        "hyperparameters": {"random_forest": {**RF_PARAMS, "random_state": seed}, "isolation_forest": {**IF_PARAMS, "contamination": contamination, "random_state": seed},
                            "tuning": "none: parameters fixed before the test partition was evaluated"},
        "timing_seconds": {"data_load": round(load_s, 2), "isolation_forest_train": round(if_train_s, 2), "random_forest_train": round(rf_train_s, 2),
                           "isolation_forest_inference_test": round(if_inf_s, 3), "random_forest_inference_test": round(rf_inf_s, 3),
                           "inference_ms_per_1000_flows": {"isolation_forest": round(1000 * if_inf_s / len(te) * 1000, 3), "random_forest": round(1000 * rf_inf_s / len(te) * 1000, 3)}},
        "metrics": {"data": "UNSW-NB15 held-out testing partition (official); NOT synthetic",
                    "isolation_forest": iso_m, "random_forest": rf_m,
                    "deduplicated_test": {"note": "same models, test rows with an exact feature duplicate in the training partition removed (leakage check)",
                                          "rows_kept": int(keep.sum()), "rows_removed": dup_n, "isolation_forest": iso_d, "random_forest": rf_d}},
    }
    if save:
        d = model_dir(); d.mkdir(parents=True, exist_ok=True)
        joblib.dump({"pre_if": pre_if, "pre_rf": pre_rf, "iso": iso, "rf": rf, "meta": meta}, d / "unsw_models.joblib", compress=3)
        write_digest(d / "unsw_models.joblib")
        (d / "unsw_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        _cache.update(key=None, bundle=None)
    return meta


_cache: dict = {"key": None, "bundle": None}


def load_models():
    """Persisted public models (joblib; load only files this application wrote). None if not trained."""
    f = model_dir() / "unsw_models.joblib"
    if not f.exists() or not verify_digest(f):  # untrusted/unsigned file: do not unpickle (retrain from the UI)
        return None
    key = (str(f), f.stat().st_mtime_ns)
    if _cache["key"] != key:
        _cache.update(key=key, bundle=joblib.load(f))
    return _cache["bundle"]


def status() -> dict:
    files = unsw.verify_files(with_checksums=False)
    present = all(files[k]["present"] for k in ("train", "test"))
    f = model_dir() / "unsw_meta.json"
    out = {"dataset": unsw.SOURCE["name"], "source": unsw.SOURCE, "data_dir": str(unsw.data_dir()), "files": files, "data_present": present,
           "categories": CATEGORIES, "model_dir": str(model_dir()), "trained": False, "synthetic": False}
    if f.exists():
        meta = json.loads(f.read_text(encoding="utf-8"))
        meta["dataset_summary"] = meta.pop("dataset")     # keep status["dataset"] as the dataset name
        out.update(trained=True, **{k: v for k, v in meta.items() if k != "preprocessing"})
        mf = model_dir() / "unsw_models.joblib"
        if not (mf.exists() and verify_digest(mf)):
            out.update(trained=False, note="model file missing or failed its integrity check (no matching .sha256); retrain to use it")
    return out


def score(bundle, flows: Flows) -> list[dict]:
    """Isolation Forest score/flag and Random Forest category/confidence for each flow."""
    sc, flag = _score_if(bundle["iso"], bundle["pre_if"].transform(flows))
    P = bundle["rf"].predict_proba(bundle["pre_rf"].transform(flows))
    cls = [str(c) for c in bundle["rf"].classes_]
    out = []
    for i in range(len(flows)):
        order = np.argsort(-P[i])
        out.append({"flow_id": int(flows.ids[i]), "anomaly_score": float(sc[i]), "anomaly_flag": bool(flag[i]), "predicted_category": cls[order[0]],
                    "confidence": float(P[i, order[0]]), "top_probabilities": {cls[j]: float(P[i, j]) for j in order[:3]}})
    return out
