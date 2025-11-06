#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Honeypot Detection - Prediction Script (V2)
- 학습 모델/메타데이터에 맞춰 예측
- 특정 토큰만 골라 예측 (--token-addr 또는 --token-addr-idx)
- 학습 시 제거했던 피처/추가 피처/클리닝 로직 동일 적용
"""

import argparse
import json
import ast
import time
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
import warnings
warnings.filterwarnings('ignore')


# ==================== CLI ====================
def parse_args():
    ap = argparse.ArgumentParser(description="Predict honeypot risk for new tokens")
    ap.add_argument("--model", default="honeypot_model_v12_lime.json",
                    help="학습된 모델 경로 (*.json)")
    ap.add_argument("--metadata", default="metadata_v12_lime.csv",
                    help="메타데이터 CSV 경로 (threshold, removed_features 포함)")
    ap.add_argument("--input-csv", default="features_with_holders_v7.csv",
                    help="예측용 피처 CSV 경로")
    ap.add_argument("--output-csv", default="honeypot_predictions.csv",
                    help="예측 결과 CSV 저장 경로")
    ap.add_argument("--output-json", default="honeypot_predictions_detail.json",
                    help="상세 결과 JSON 저장 경로")

    # 단일/부분 예측을 위한 선택 필터
    ap.add_argument("--token-addr", default=None,
                    help="특정 토큰 주소(0x...)만 예측 (CSV에 token_addr 컬럼 필요)")
    ap.add_argument("--token-addr-idx", type=int, default=None,
                    help="특정 token_addr_idx 만 예측 (CSV에 token_addr_idx 컬럼 필요)")

    return ap.parse_args()


# ==================== Feature Engineering (학습과 동일) ====================
def create_advanced_features(df: pd.DataFrame, verbose: bool = True) -> pd.DataFrame:
    if verbose:
        print("🔧 Creating advanced features...")

    df = df.copy()
    # 상호작용
    df['sell_vol_per_cnt']     = df['total_sell_vol'] / (df['total_sell_cnt'] + 1)
    df['buy_vol_per_cnt']      = df['total_buy_vol'] / (df['total_buy_cnt'] + 1)
    df['sell_buy_cnt_ratio']   = df['total_sell_cnt'] / (df['total_buy_cnt'] + 1)
    df['sell_buy_vol_ratio']   = df['total_sell_vol'] / (df['total_buy_vol'] + 1)

    df['owner_sell_ratio']     = df['total_owner_sell_cnt'] / (df['total_sell_cnt'] + 1)
    df['non_owner_sell_ratio'] = df['total_non_owner_sell_cnt'] / (df['total_sell_cnt'] + 1)

    df['seller_buyer_ratio']   = df['unique_sellers'] / (df['unique_buyers'] + 1)
    df['avg_sell_per_seller']  = df['total_sell_cnt'] / (df['unique_sellers'] + 1)
    df['avg_buy_per_buyer']    = df['total_buy_cnt'] / (df['unique_buyers'] + 1)
    df['trade_balance']        = (df['total_buy_cnt'] - df['total_sell_cnt']) / (df['total_buy_cnt'] + df['total_sell_cnt'] + 1)

    # 통계적
    df['liquidity_ratio']      = df['windows_with_activity'] / (df['total_windows'] + 1)
    df['sell_concentration']   = df['max_sell_share'] * df['total_sell_cnt']
    df['activity_intensity']   = (df['windows_with_activity'] / (df['total_windows'] + 1)) * (df['total_sell_cnt'] + df['total_buy_cnt'])
    df['vol_log_diff']         = df['total_sell_vol_log'] - df['total_buy_vol_log']
    df['block_window_ratio']   = df['total_sell_block_windows'] / (df['consecutive_sell_block_windows'] + 1)

    # 도메인
    df['high_concentration']   = (df['max_sell_share'] > 0.5).astype(int)

    # 로그 변환
    for col in ['sell_vol_per_cnt', 'buy_vol_per_cnt', 'sell_concentration']:
        df[f'{col}_log'] = np.log1p(df[col])

    if verbose:
        print("  ✅ Added engineered features")
    return df


def clean_data(df: pd.DataFrame, verbose: bool = True) -> pd.DataFrame:
    if verbose:
        print("  🧹 Cleaning data...")
    df = df.replace([np.inf, -np.inf], np.nan).fillna(0)
    float32_min, float32_max = np.finfo(np.float32).min, np.finfo(np.float32).max
    num_cols = df.select_dtypes(include=np.number).columns
    df[num_cols] = df[num_cols].clip(lower=float32_min, upper=float32_max)
    if verbose:
        print("  ✅ Cleaning complete.")
    return df


BASE_REMOVE = [
    'whale_total_pct', 'small_holders_pct', 'holder_balance_std',
    'holder_balance_cv', 'hhi_index', 'whale_count'
]


def parse_removed_features(x) -> list:
    if pd.isna(x):
        return []
    s = str(x).strip()
    if s in ("", "[]"):
        return []
    try:
        return list(ast.literal_eval(s))
    except Exception:
        try:
            return json.loads(s)
        except Exception:
            return []


# ==================== Main ====================
def main():
    args = parse_args()

    start_time = time.time()
    print("=" * 70)
    print("🔍 Honeypot Detection - Prediction Mode (V2)")
    print("=" * 70)

    # ----- 모델 로드 -----
    print("\n📦 Loading trained model...")
    model_path = Path(args.model)
    if not model_path.exists():
        print(f"❌ Error: Model file not found: {model_path}")
        return

    model = xgb.XGBClassifier()
    model.load_model(str(model_path))
    print(f"  ✅ Loaded model: {model_path.name}")

    # ----- 메타데이터 로드 (threshold, removed_features) -----
    meta_path = Path(args.metadata)
    if meta_path.exists():
        meta_row = pd.read_csv(meta_path).iloc[0]
        threshold = float(meta_row.get('threshold', 0.5))
        removed_features = parse_removed_features(meta_row.get('removed_features', ""))
        print(f"  ✅ Loaded metadata: threshold={threshold:.3f}, removed_features={len(removed_features)}")
    else:
        threshold = 0.5
        removed_features = []
        print("  ⚠️  Metadata not found. Using default threshold=0.5, removed_features=[]")

    # ----- 입력 데이터 로드 -----
    print("\n📂 Loading new data to predict...")
    in_path = Path(args.input_csv)
    if not in_path.exists():
        print(f"❌ Error: Data file not found: {in_path}")
        return

    df_raw = pd.read_csv(in_path)
    print(f"  ✅ Loaded {len(df_raw):,} rows")

    # 원본 id 컬럼 보존
    token_addr_idx = df_raw['token_addr_idx'] if 'token_addr_idx' in df_raw.columns else pd.Series(range(len(df_raw)))
    token_addr_col = df_raw['token_addr'] if 'token_addr' in df_raw.columns else pd.Series([None]*len(df_raw))

    # ----- 선택적 필터링 -----
    if args.token_addr is not None:
        if 'token_addr' not in df_raw.columns:
            print("❌ Error: --token-addr를 사용하려면 input CSV에 'token_addr' 컬럼이 있어야 합니다.")
            return
        before = len(df_raw)
        df_raw = df_raw[df_raw['token_addr'].str.lower() == args.token_addr.lower()]
        print(f"  🔎 Filter by token_addr: {args.token_addr} -> {len(df_raw)} row(s) (from {before})")
        if df_raw.empty:
            print("❌ Error: 해당 token_addr가 CSV에 없습니다.")
            return

    if args.token_addr_idx is not None:
        if 'token_addr_idx' not in df_raw.columns:
            print("❌ Error: --token-addr-idx를 사용하려면 input CSV에 'token_addr_idx' 컬럼이 있어야 합니다.")
            return
        before = len(df_raw)
        df_raw = df_raw[df_raw['token_addr_idx'] == args.token_addr_idx]
        print(f"  🔎 Filter by token_addr_idx: {args.token_addr_idx} -> {len(df_raw)} row(s) (from {before})")
        if df_raw.empty:
            print("❌ Error: 해당 token_addr_idx가 CSV에 없습니다.")
            return

    # ----- 학습과 동일한 컬럼 처리 -----
    df = df_raw.copy()
    keep_id_cols = []
    for c in ['token_addr_idx', 'token_addr']:
        if c in df.columns:
            keep_id_cols.append(c)
    drop_cols = keep_id_cols + (['label'] if 'label' in df.columns else [])
    if drop_cols:
        df = df.drop(columns=drop_cols)

    # 학습 시 제거했던 피처 제거
    df = df[[c for c in df.columns if c not in BASE_REMOVE]]

    # ----- 고급 피처 & 클리닝 -----
    print("\n🔧 Applying Feature Engineering...")
    df = create_advanced_features(df, verbose=True)
    df = clean_data(df, verbose=True)

    # 메타데이터의 removed_features도 제거
    if removed_features:
        df = df[[c for c in df.columns if c not in removed_features]]

    # ----- 피처 정합성 (모델 기준으로 맞추기) -----
    if hasattr(model, "feature_names_in_"):
        need = list(model.feature_names_in_)
        # 누락 피처 0으로 보강
        for c in need:
            if c not in df.columns:
                df[c] = 0.0
        # 초과 피처 제거 + 순서 정렬
        df = df[need]

    print(f"  ✅ Processed features: {df.shape[1]} features")

    # ----- 예측 -----
    print("\n🎯 Making predictions...")
    proba = model.predict_proba(df.values)[:, 1]
    pred = (proba >= threshold).astype(int)

    n_honeypots = int((pred == 1).sum())
    n_safe = int((pred == 0).sum())
    hp_rate = n_honeypots / len(pred) * 100.0

    print("\n  ✅ Prediction complete!")
    print(f"    🚨 Honeypots detected: {n_honeypots} ({hp_rate:.1f}%)")
    print(f"    ✅ Safe tokens: {n_safe} ({100.0 - hp_rate:.1f}%)")

    # ----- (옵션) 라벨이 있다면 검증 지표 출력 -----
    has_labels = 'label' in df_raw.columns
    if has_labels:
        y_true = df_raw['label'].values
        acc = accuracy_score(y_true, pred)
        prec = precision_score(y_true, pred, zero_division=0)
        rec = recall_score(y_true, pred, zero_division=0)
        f1 = f1_score(y_true, pred, zero_division=0)
        print("\n  📊 Validation Metrics:")
        print(f"    Accuracy:  {acc:.4f}")
        print(f"    Precision: {prec:.4f}")
        print(f"    Recall:    {rec:.4f}")
        print(f"    F1-score:  {f1:.4f}")

    # ----- 결과 저장 -----
    print("\n💾 Saving results...")

    # 결과 프레임 구성
    out = pd.DataFrame({
        'token_addr_idx': df_raw['token_addr_idx'] if 'token_addr_idx' in df_raw.columns else range(len(df_raw)),
        'token_addr': df_raw['token_addr'] if 'token_addr' in df_raw.columns else None,
        'honeypot_probability': proba,
        'prediction': pred,
        'prediction_label': np.where(pred == 1, "HONEYPOT", "SAFE"),
        'threshold': threshold
    })

    # 위험 레벨(참고용)
    out['risk_level'] = pd.cut(
        out['honeypot_probability'],
        bins=[0, 0.3, 0.6, 1.0],
        labels=['LOW', 'MEDIUM', 'HIGH'],
        include_lowest=True
    )

    if has_labels:
        out['actual_label'] = df_raw['label'].values
        out['correct'] = (out['prediction'] == out['actual_label']).astype(bool)

    out = out.sort_values('honeypot_probability', ascending=False)

    Path(args.output_csv).parent.mkdir(parents=True, exist_ok=True)
    out.to_csv(args.output_csv, index=False)
    print(f"  ✅ Saved: {args.output_csv}")

    # 상세 JSON (Top 10)
    top10 = out.head(10).copy()
    detailed = {
        'summary': {
            'total_tokens': int(len(out)),
            'honeypots_detected': n_honeypots,
            'safe_tokens': n_safe,
            'honeypot_rate': float(hp_rate),
            'threshold_used': float(threshold)
        },
        'top_10_risky_tokens': []
    }
    if has_labels:
        detailed['summary'].update({
            'validation_metrics': {
                'accuracy': float(acc),
                'precision': float(prec),
                'recall': float(rec),
                'f1_score': float(f1)
            }
        })

    for i, row in enumerate(top10.itertuples(index=False), 1):
        detailed['top_10_risky_tokens'].append({
            'rank': i,
            'token_addr_idx': int(row.token_addr_idx),
            'token_addr': (None if pd.isna(row.token_addr) else str(row.token_addr)),
            'probability': float(row.honeypot_probability),
            'prediction': str(row.prediction_label),
            'risk_level': str(row.risk_level)
        })

    with open(args.output_json, 'w', encoding='utf-8') as f:
        json.dump(detailed, f, indent=2, ensure_ascii=False)
    print(f"  ✅ Saved: {args.output_json}")

    # ----- 요약 출력 -----
    print("\n" + "=" * 70)
    print("🎉 Prediction Complete (V2)!")
    print("=" * 70)
    print("\n📊 Summary:")
    print(f"  • Total tokens analyzed: {len(out):,}")
    print(f"  • Honeypots detected: {n_honeypots:,} ({hp_rate:.1f}%)")
    print(f"  • Safe tokens: {n_safe:,} ({100.0-hp_rate:.1f}%)")

    if has_labels:
        print(f"\n✅ Validation (with labels):")
        print(f"  • Accuracy: {acc:.2%}")
        print(f"  • F1-score: {f1:.2%}")

    print("\n🚨 Top 5 Most Risky Tokens:")
    for i, row in out.head(5).iterrows():
        print(f"  {i+1}. {row.get('token_addr', row['token_addr_idx'])}")
        print(f"     Probability: {row['honeypot_probability']:.4f} | Risk: {row['risk_level']}")

    total_elapsed = time.time() - start_time
    print("\n" + "=" * 70)
    print(f"⏱️  Total execution time: {total_elapsed:.2f} seconds ({total_elapsed/60:.2f} minutes)")
    print("=" * 70)


if __name__ == "__main__":
    main()
