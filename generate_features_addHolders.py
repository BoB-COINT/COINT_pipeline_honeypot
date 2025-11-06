#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from __future__ import annotations
import csv, json, re, sys, time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, getcontext
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
import math

getcontext().prec = 28

# -------------------- 상수 --------------------
ZERO_ADDR = "0x0000000000000000000000000000000000000000"
WINDOW_SECONDS = 5
DEBUG = False  # True로 설정 시 상세 디버그 정보 출력

# -------------------- 데이터 구조 --------------------
@dataclass
class PairEvent:
    token_addr_idx: str
    timestamp: datetime
    tx_hash: str
    evt_type: str
    reserve0: Optional[Decimal]
    reserve1: Optional[Decimal]
    total_supply: Optional[Decimal]
    amount0_in: Optional[Decimal]
    amount1_in: Optional[Decimal]
    amount0_out: Optional[Decimal]
    amount1_out: Optional[Decimal]
    sender: Optional[str]
    to: Optional[str]
    pair_addr: Optional[str]
    token0: Optional[str] = None
    token1: Optional[str] = None
    target_token_addr: Optional[str] = None

@dataclass
class HolderInfo:
    """홀더 정보"""
    token_addr: str
    holder_addr: str
    balance: float
    rel_to_total: float  # 전체 공급량 대비 비율 (%)

@dataclass
class WindowFeature:
    buy_cnt: int
    sell_cnt: int
    owner_sell_cnt: int
    owner_sell_vol: Decimal
    non_owner_sell_cnt: int
    buy_vol: Decimal
    sell_vol: Decimal
    unique_sellers: int
    unique_buyers: int
    unique_owner_sellers: int
    burn_events: int
    mint_events: int
    sync_events: int
    swap_events: int
    sell_block_flag: int

@dataclass
class HolderFeature:
    """홀더 통계 피처"""
    # 상위 홀더 집중도
    top1_holder_pct: float  # 상위 1위 홀더가 가진 비율
    top5_holder_pct: float  # 상위 5위 홀더가 가진 비율
    top10_holder_pct: float  # 상위 10위 홀더가 가진 비율
    
    # 지니 계수 (토큰 분배 불평등도: 0~1, 1에 가까울수록 집중)
    gini_coefficient: float
    
    # 홀더 수 관련
    total_holders: int  # 전체 홀더 수
    
    # 대형 홀더 분석
    whale_count: int  # 5% 이상 보유한 고래 수
    whale_total_pct: float  # 고래들이 보유한 총 비율
    
    # 중소형 홀더 분석
    small_holders_pct: float  # 0.1% 미만 보유 홀더 비율
    
    # 분포 통계
    holder_balance_std: float  # 홀더 잔액 표준편차 (정규화)
    holder_balance_cv: float  # 변동계수 (CV = std/mean)
    
    # Herfindahl–Hirschman Index (HHI) - 집중도 지수
    hhi_index: float  # 각 홀더 점유율 제곱의 합 (0~10000)

@dataclass
class TokenFeature:
    token_addr_idx: str
    total_buy_cnt: int
    total_sell_cnt: int
    total_owner_sell_cnt: int
    total_non_owner_sell_cnt: int
    imbalance_rate: float
    total_windows: int
    windows_with_activity: int
    total_burn_events: int
    total_mint_events: int
    s_owner_count: int
    total_sell_vol: float
    total_buy_vol: float
    total_owner_sell_vol: float
    total_sell_vol_log: float
    total_buy_vol_log: float
    total_owner_sell_vol_log: float
    liquidity_event_mask: int
    max_sell_share: float
    unique_sellers: int
    unique_buyers: int
    consecutive_sell_block_windows: int
    total_sell_block_windows: int
    
    # 홀더 피처 추가
    top1_holder_pct: float
    top5_holder_pct: float
    top10_holder_pct: float
    gini_coefficient: float
    total_holders: int
    whale_count: int
    whale_total_pct: float
    small_holders_pct: float
    holder_balance_std: float
    holder_balance_cv: float
    hhi_index: float

# -------------------- 유틸 --------------------
def parse_iso(v: str) -> datetime:
    if not v: raise ValueError("Empty timestamp")
    if v.endswith("Z"): v = v[:-1] + "+00:00"
    dt = datetime.fromisoformat(v)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)

def parse_decimal(v: Optional[str]) -> Optional[Decimal]:
    if v is None or str(v).strip()=="":
        return None
    try: return Decimal(str(v))
    except InvalidOperation: return None

def try_json(s: Optional[str]) -> Optional[dict]:
    if not s or not isinstance(s, str): return None
    try: return json.loads(s.replace("'", '"'))
    except Exception: return None

def floor_to_window(dt: datetime, window_seconds: int) -> datetime:
    epoch = int(dt.timestamp())
    return datetime.fromtimestamp(epoch - (epoch % window_seconds), tz=timezone.utc)

def longest_consecutive_ones(flags: List[int]) -> int:
    best = cur = 0
    for f in flags:
        if f:
            cur += 1
            if cur > best: best = cur
        else:
            cur = 0
    return best

def log1p_safe(value: float) -> float:
    """안전한 log1p 변환 (음수 방지)"""
    return math.log1p(max(0.0, value))

# -------------------- 홀더 통계 계산 --------------------
def calculate_gini_coefficient(balances: List[float]) -> float:
    """
    지니 계수 계산 (0~1, 1에 가까울수록 불평등)
    완전 평등: 0, 완전 불평등: 1
    """
    if not balances or len(balances) == 1:
        return 0.0
    
    sorted_balances = sorted(balances)
    n = len(sorted_balances)
    cumsum = 0.0
    total = sum(sorted_balances)
    
    if total == 0:
        return 0.0
    
    for i, b in enumerate(sorted_balances):
        cumsum += b * (n - i)
    
    return (2 * cumsum) / (n * total) - (n + 1) / n

def calculate_hhi_index(percentages: List[float]) -> float:
    """
    HHI (Herfindahl–Hirschman Index) 계산
    각 홀더의 점유율(%)의 제곱의 합
    0~10000 범위, 값이 클수록 집중도가 높음
    """
    return sum(p * p for p in percentages)

def compute_holder_features(holders: List[HolderInfo]) -> HolderFeature:
    """홀더 데이터로부터 통계 피처 계산"""
    
    if not holders:
        return HolderFeature(
            top1_holder_pct=0.0,
            top5_holder_pct=0.0,
            top10_holder_pct=0.0,
            gini_coefficient=0.0,
            total_holders=0,
            whale_count=0,
            whale_total_pct=0.0,
            small_holders_pct=0.0,
            holder_balance_std=0.0,
            holder_balance_cv=0.0,
            hhi_index=0.0,
        )
    
    # 홀더를 보유량 기준 내림차순 정렬
    sorted_holders = sorted(holders, key=lambda h: h.rel_to_total, reverse=True)
    
    # 상위 홀더 집중도
    top1_holder_pct = sorted_holders[0].rel_to_total if len(sorted_holders) >= 1 else 0.0
    top5_holder_pct = sum(h.rel_to_total for h in sorted_holders[:5])
    top10_holder_pct = sum(h.rel_to_total for h in sorted_holders[:10])
    
    # 지니 계수
    balances = [h.balance for h in holders]
    gini_coefficient = calculate_gini_coefficient(balances)
    
    # 고래 분석 (5% 이상 보유)
    whales = [h for h in holders if h.rel_to_total >= 5.0]
    whale_count = len(whales)
    whale_total_pct = sum(h.rel_to_total for h in whales)
    
    # 소형 홀더 분석 (0.1% 미만)
    small_holders = [h for h in holders if h.rel_to_total < 0.1]
    small_holders_pct = (len(small_holders) / len(holders) * 100) if holders else 0.0
    
    # 잔액 분포 통계
    if len(balances) > 1:
        mean_balance = sum(balances) / len(balances)
        variance = sum((b - mean_balance) ** 2 for b in balances) / len(balances)
        std_balance = math.sqrt(variance)
        
        # 정규화된 표준편차 (총합 대비)
        total_balance = sum(balances)
        holder_balance_std = std_balance / total_balance if total_balance > 0 else 0.0
        
        # 변동계수 (CV)
        holder_balance_cv = std_balance / mean_balance if mean_balance > 0 else 0.0
    else:
        holder_balance_std = 0.0
        holder_balance_cv = 0.0
    
    # HHI 지수
    percentages = [h.rel_to_total for h in holders]
    hhi_index = calculate_hhi_index(percentages)
    
    return HolderFeature(
        top1_holder_pct=top1_holder_pct,
        top5_holder_pct=top5_holder_pct,
        top10_holder_pct=top10_holder_pct,
        gini_coefficient=gini_coefficient,
        total_holders=len(holders),
        whale_count=whale_count,
        whale_total_pct=whale_total_pct,
        small_holders_pct=small_holders_pct,
        holder_balance_std=holder_balance_std,
        holder_balance_cv=holder_balance_cv,
        hhi_index=hhi_index,
    )

# -------------------- 홀더 데이터 로더 --------------------
def load_holder_data(path: Path) -> Dict[str, List[HolderInfo]]:
    """
    홀더 CSV 파일 로드
    형식: token_addr,holder_addr,balance,rel_to_total
    """
    holders_by_token: Dict[str, List[HolderInfo]] = {}
    
    if not path.exists():
        print(f"[WARN] Holder file not found: {path}. Skipping holder features.")
        return holders_by_token
    
    errs = 0
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row_idx, row in enumerate(reader, 1):
            try:
                token_addr = (row.get("token_addr") or "").strip().lower()
                holder_addr = (row.get("holder_addr") or "").strip().lower()
                
                if not token_addr or not holder_addr:
                    continue
                
                # balance와 rel_to_total 파싱
                balance_str = (row.get("balance") or "0").strip()
                rel_to_total_str = (row.get("rel_to_total") or "0").strip()
                
                try:
                    balance = float(balance_str)
                    rel_to_total = float(rel_to_total_str)
                except ValueError:
                    continue
                
                holder_info = HolderInfo(
                    token_addr=token_addr,
                    holder_addr=holder_addr,
                    balance=balance,
                    rel_to_total=rel_to_total
                )
                
                holders_by_token.setdefault(token_addr, []).append(holder_info)
                
            except Exception as e:
                if DEBUG and errs < 10:
                    print(f"[WARN] Holder row {row_idx} error: {e}")
                errs += 1
                continue
    
    if errs > 0:
        print(f"[INFO] holders.csv parse errors: {errs} rows skipped")
    
    return holders_by_token

# -------------------- S_owner --------------------
def identify_s_owner(pair_events: List[PairEvent]) -> Set[str]:
    s: Set[str] = set()
    for evt in pair_events:
        if evt.evt_type.lower() in ("mint", "burn"):
            if evt.sender and evt.sender != ZERO_ADDR:
                s.add(evt.sender.lower())
            if evt.to and evt.to != ZERO_ADDR:
                s.add(evt.to.lower())
    return s

# -------------------- 로더 --------------------
def load_pair_events(path: Path) -> Dict[str, List[PairEvent]]:
    m: Dict[str, List[PairEvent]] = {}
    if not path.exists():
        raise FileNotFoundError(f"pair_evt.csv not found: {path}")
    
    errs = 0
    temp: Dict[str, List[PairEvent]] = {}
    
    with open(path, newline="", encoding="utf-8") as f:
        for row_idx, row in enumerate(csv.DictReader(f), 1):
            try:
                # 기본 필드 검증
                token_idx = (row.get("token_addr_idx") or "").strip()
                if not token_idx:
                    continue
                
                timestamp_str = (row.get("timestamp") or "").strip()
                if not timestamp_str:
                    continue
                
                evt_type = (row.get("evt_type") or "").strip()
                if not evt_type:
                    continue
                
                # evt_type이 숫자나 이상한 값인 경우 스킵
                if evt_type.replace(".", "").isdigit():
                    continue
                
                # timestamp가 숫자만 있는 경우 스킵 (잘못된 행)
                if timestamp_str.replace(".", "").replace("-", "").replace("+", "").replace(":", "").replace(" ", "").isdigit() and ":" not in timestamp_str:
                    continue
                
                # 타임스탬프 파싱
                try:
                    timestamp = parse_iso(timestamp_str)
                except Exception:
                    continue
                
                t0 = (row.get("token0") or "").strip()
                t1 = (row.get("token1") or "").strip()
                
                # evt_log 파싱 (안전하게)
                evt_log = row.get("evt_log", "")
                evt_data = {}
                if evt_log and isinstance(evt_log, str) and evt_log.strip():
                    evt_data = try_json(evt_log) or {}
                
                # amount 값 추출 (evt_log 우선, 없으면 컬럼값)
                if evt_data and evt_type.lower() == "swap":
                    amount0_in = parse_decimal(str(evt_data.get("amount0In", "")))
                    amount1_in = parse_decimal(str(evt_data.get("amount1In", "")))
                    amount0_out = parse_decimal(str(evt_data.get("amount0Out", "")))
                    amount1_out = parse_decimal(str(evt_data.get("amount1Out", "")))
                else:
                    amount0_in = parse_decimal(row.get("amount0In"))
                    amount1_in = parse_decimal(row.get("amount1In"))
                    amount0_out = parse_decimal(row.get("amount0Out"))
                    amount1_out = parse_decimal(row.get("amount1Out"))
                
                # reserve 추출 (evt_log 우선)
                if evt_data and evt_type.lower() == "sync":
                    reserve0 = parse_decimal(str(evt_data.get("reserve0", "")))
                    reserve1 = parse_decimal(str(evt_data.get("reserve1", "")))
                else:
                    reserve0 = parse_decimal(row.get("reserve0"))
                    reserve1 = parse_decimal(row.get("reserve1"))
                
                pe = PairEvent(
                    token_addr_idx=token_idx,
                    timestamp=timestamp,
                    tx_hash=(row.get("tx_hash") or "").strip(),
                    evt_type=evt_type,
                    reserve0=reserve0,
                    reserve1=reserve1,
                    total_supply=parse_decimal(row.get("total_supply") or row.get("lp_total_supply")),
                    amount0_in=amount0_in,
                    amount1_in=amount1_in,
                    amount0_out=amount0_out,
                    amount1_out=amount1_out,
                    sender=(row.get("tx_from") or row.get("sender") or "").lower().strip() or None,
                    to=(row.get("tx_to") or row.get("to") or "").lower().strip() or None,
                    pair_addr=None,
                    token0=t0.lower() if t0 else None,
                    token1=t1.lower() if t1 else None,
                )
                
                temp.setdefault(token_idx, []).append(pe)
                            
            except Exception as e:
                if DEBUG and errs < 10:  # 처음 10개 에러만 출력
                    print(f"[WARN] Row {row_idx} parse error: {e}")
                errs += 1
                continue
    
    if errs:
        print(f"[INFO] pair_evt.csv parse errors: {errs} rows skipped")
    
    # 각 token_idx에 대해 실제 토큰 주소 결정
    for token_idx, evts in temp.items():
        target_addr = None
        for e in evts:
            if e.token0 and e.token1:
                if token_idx.lower().startswith("0x"):
                    target_addr = token_idx.lower()
                else:
                    if e.reserve0 and e.reserve1:
                        if e.reserve0 > e.reserve1 * 100:
                            target_addr = e.token0
                        elif e.reserve1 > e.reserve0 * 100:
                            target_addr = e.token1
                if target_addr:
                    break
        
        for e in evts:
            e.target_token_addr = target_addr
        
        m[token_idx] = evts
    
    return m

# -------------------- Swap 방향 결정 --------------------
def determine_swap_direction(evt: PairEvent) -> Tuple[str, Optional[Decimal]]:
    if not evt.target_token_addr:
        return ("unknown", None)
    
    in0 = evt.amount0_in or Decimal(0)
    out0 = evt.amount0_out or Decimal(0)
    in1 = evt.amount1_in or Decimal(0)
    out1 = evt.amount1_out or Decimal(0)
    
    net0 = in0 - out0
    net1 = in1 - out1
    
    is_token0 = (evt.target_token_addr == evt.token0)
    
    if is_token0:
        if net0 < 0:
            return ("sell", abs(net0))
        elif net0 > 0:
            return ("buy", abs(net0))
    else:
        if net1 < 0:
            return ("sell", abs(net1))
        elif net1 > 0:
            return ("buy", abs(net1))
    
    return ("unknown", None)

# -------------------- Window Features --------------------
def generate_window_features(
    pair_events: List[PairEvent],
    window_seconds: int,
    s_owner: Set[str],
    token_id_for_log: str = "",
) -> List[WindowFeature]:
    
    if not pair_events:
        return []
    
    swaps = [e for e in pair_events if e.evt_type.lower() == "swap"]
    
    if not swaps:
        return []
    
    swaps_sorted = sorted(swaps, key=lambda x: x.timestamp)
    
    first_ts = swaps_sorted[0].timestamp
    last_ts = swaps_sorted[-1].timestamp
    
    first_win = floor_to_window(first_ts, window_seconds)
    last_win = floor_to_window(last_ts, window_seconds)
    
    total_sec = int((last_win - first_win).total_seconds())
    num_windows = (total_sec // window_seconds) + 1
    
    windows: Dict[datetime, WindowFeature] = {}
    
    for i in range(num_windows):
        w_start = first_win + timedelta(seconds=i * window_seconds)
        windows[w_start] = WindowFeature(
            buy_cnt=0, sell_cnt=0,
            owner_sell_cnt=0, owner_sell_vol=Decimal(0),
            non_owner_sell_cnt=0,
            buy_vol=Decimal(0), sell_vol=Decimal(0),
            unique_sellers=0, unique_buyers=0,
            unique_owner_sellers=0,
            burn_events=0, mint_events=0,
            sync_events=0, swap_events=0,
            sell_block_flag=0,
        )
    
    # 이벤트별 집계
    for evt in pair_events:
        w_key = floor_to_window(evt.timestamp, window_seconds)
        if w_key not in windows:
            continue
        
        wf = windows[w_key]
        etype = evt.evt_type.lower()
        
        if etype == "burn":
            wf.burn_events += 1
        elif etype == "mint":
            wf.mint_events += 1
        elif etype == "sync":
            wf.sync_events += 1
        elif etype == "swap":
            wf.swap_events += 1
    
    # Swap 집계
    for swap in swaps_sorted:
        w_key = floor_to_window(swap.timestamp, window_seconds)
        if w_key not in windows:
            continue
        
        wf = windows[w_key]
        direction, vol = determine_swap_direction(swap)
        sender_lower = swap.sender.lower() if swap.sender else ""
        
        if direction == "sell":
            wf.sell_cnt += 1
            if vol:
                wf.sell_vol += vol
            
            is_owner = (sender_lower in s_owner)
            if is_owner:
                wf.owner_sell_cnt += 1
                if vol:
                    wf.owner_sell_vol += vol
            else:
                wf.non_owner_sell_cnt += 1
        
        elif direction == "buy":
            wf.buy_cnt += 1
            if vol:
                wf.buy_vol += vol
    
    # unique seller/buyer 계산
    for w_key, wf in windows.items():
        w_end = w_key + timedelta(seconds=window_seconds)
        
        sellers_in_window: Set[str] = set()
        buyers_in_window: Set[str] = set()
        owner_sellers_in_window: Set[str] = set()
        
        for sw in swaps_sorted:
            if w_key <= sw.timestamp < w_end:
                direction, _ = determine_swap_direction(sw)
                sender_lower = sw.sender.lower() if sw.sender else ""
                to_lower = sw.to.lower() if sw.to else ""
                
                if direction == "sell" and sender_lower:
                    sellers_in_window.add(sender_lower)
                    if sender_lower in s_owner:
                        owner_sellers_in_window.add(sender_lower)
                elif direction == "buy" and to_lower:
                    buyers_in_window.add(to_lower)
        
        wf.unique_sellers = len(sellers_in_window)
        wf.unique_buyers = len(buyers_in_window)
        wf.unique_owner_sellers = len(owner_sellers_in_window)
        
        # sell_block_flag 판정
        if wf.sell_cnt > 0 and wf.buy_cnt == 0:
            wf.sell_block_flag = 1
    
    result = [windows[k] for k in sorted(windows.keys())]
    
    return result

# -------------------- 토큰 집계 --------------------
def aggregate_to_token_feature(
    token_idx: str,
    windows: List[WindowFeature],
    s_owner: Set[str],
    pair_evts: List[PairEvent],
    holder_feature: HolderFeature,
) -> TokenFeature:
    
    total_buy_cnt = sum(w.buy_cnt for w in windows)
    total_sell_cnt = sum(w.sell_cnt for w in windows)
    total_owner_sell_cnt = sum(w.owner_sell_cnt for w in windows)
    total_non_owner_sell_cnt = sum(w.non_owner_sell_cnt for w in windows)
    
    # imbalance_rate 계산
    imb_vals = []
    for w in windows:
        d = w.buy_cnt + w.sell_cnt
        if d > 0:
            imb_vals.append((w.buy_cnt - w.sell_cnt) / d)
    imbalance_rate = (sum(imb_vals) / len(imb_vals)) if imb_vals else 0.0
    
    total_windows = len(windows)
    windows_with_activity = sum(1 for w in windows if (w.buy_cnt + w.sell_cnt) > 0)
    
    total_burn_events = sum(w.burn_events for w in windows)
    total_mint_events = sum(w.mint_events for w in windows)
    
    # 볼륨 계산 (원시값)
    total_sell_vol_dec = sum((w.sell_vol for w in windows), start=Decimal(0))
    total_buy_vol_dec = sum((w.buy_vol for w in windows), start=Decimal(0))
    total_owner_sell_vol_dec = sum((w.owner_sell_vol for w in windows), start=Decimal(0))
    
    total_sell_vol = float(total_sell_vol_dec)
    total_buy_vol = float(total_buy_vol_dec)
    total_owner_sell_vol = float(total_owner_sell_vol_dec)
    
    # 로그 변환 (XGBoost를 위한 스케일 조정)
    total_sell_vol_log = log1p_safe(total_sell_vol)
    total_buy_vol_log = log1p_safe(total_buy_vol)
    total_owner_sell_vol_log = log1p_safe(total_owner_sell_vol)
    
    # liquidity_event_mask
    liquidity_event_mask = 0
    if total_mint_events > 0:
        liquidity_event_mask |= 1
    if total_burn_events > 0:
        liquidity_event_mask |= 2
    if sum(w.sync_events for w in windows) > 0:
        liquidity_event_mask |= 4
    
    # max_sell_share 계산
    seller_cnt: Dict[str, int] = {}
    for e in pair_evts:
        if e.evt_type.lower() == "swap" and e.sender:
            direction, _ = determine_swap_direction(e)
            if direction == "sell":
                seller = e.sender.lower()
                seller_cnt[seller] = seller_cnt.get(seller, 0) + 1
    
    if total_sell_cnt > 0 and seller_cnt:
        max_sell_share = max(seller_cnt.values()) / total_sell_cnt
    else:
        max_sell_share = 0.0
    
    # unique sellers/buyers
    all_sellers = set()
    all_buyers = set()
    for e in pair_evts:
        if e.evt_type.lower() == "swap":
            direction, _ = determine_swap_direction(e)
            if direction == "sell" and e.sender:
                all_sellers.add(e.sender.lower())
            elif direction == "buy" and e.to:
                all_buyers.add(e.to.lower())
    
    # sell_block 관련
    sell_block_flags = [w.sell_block_flag for w in windows]
    consecutive_sell_block_windows = longest_consecutive_ones(sell_block_flags)
    total_sell_block_windows = sum(sell_block_flags)
    
    return TokenFeature(
        token_addr_idx=token_idx,
        total_buy_cnt=total_buy_cnt,
        total_sell_cnt=total_sell_cnt,
        total_owner_sell_cnt=total_owner_sell_cnt,
        total_non_owner_sell_cnt=total_non_owner_sell_cnt,
        imbalance_rate=imbalance_rate,
        total_windows=total_windows,
        windows_with_activity=windows_with_activity,
        total_burn_events=total_burn_events,
        total_mint_events=total_mint_events,
        s_owner_count=len(s_owner),
        total_sell_vol=total_sell_vol,
        total_buy_vol=total_buy_vol,
        total_owner_sell_vol=total_owner_sell_vol,
        total_sell_vol_log=total_sell_vol_log,
        total_buy_vol_log=total_buy_vol_log,
        total_owner_sell_vol_log=total_owner_sell_vol_log,
        liquidity_event_mask=liquidity_event_mask,
        max_sell_share=max_sell_share,
        unique_sellers=len(all_sellers),
        unique_buyers=len(all_buyers),
        consecutive_sell_block_windows=consecutive_sell_block_windows,
        total_sell_block_windows=total_sell_block_windows,
        # 홀더 피처
        top1_holder_pct=holder_feature.top1_holder_pct,
        top5_holder_pct=holder_feature.top5_holder_pct,
        top10_holder_pct=holder_feature.top10_holder_pct,
        gini_coefficient=holder_feature.gini_coefficient,
        total_holders=holder_feature.total_holders,
        whale_count=holder_feature.whale_count,
        whale_total_pct=holder_feature.whale_total_pct,
        small_holders_pct=holder_feature.small_holders_pct,
        holder_balance_std=holder_feature.holder_balance_std,
        holder_balance_cv=holder_feature.holder_balance_cv,
        hhi_index=holder_feature.hhi_index,
    )

# -------------------- 메인 --------------------
def main():
    # ⏱️ 전체 실행 시간 측정 시작
    start_time = time.time()
    
    BASE = Path(".")
    PAIR_EVENTS_PATH = BASE / "pair_evt.csv"
    HOLDERS_PATH = BASE / "holders.csv"  # 홀더 데이터 파일
    OUTPUT_PATH = BASE / "features_with_holders_v7.csv"
    
    print("=" * 70)
    print("🚀 Honeypot Feature Extraction with Holder Statistics (v7)")
    print("=" * 70)
    print("📊 New Features:")
    print("  ✅ Top holder concentration (top1, top5, top10)")
    print("  ✅ Gini coefficient (inequality measure)")
    print("  ✅ Whale analysis (5%+ holders)")
    print("  ✅ HHI index (market concentration)")
    print("  ✅ Holder distribution statistics")
    print("=" * 70)
    
    print("\n[1/5] Loading pair events...")
    step_start = time.time()
    pair_events = load_pair_events(PAIR_EVENTS_PATH)
    all_token_ids = sorted(pair_events.keys())
    step_elapsed = time.time() - step_start
    print(f"  ✅ Loaded {len(all_token_ids)} tokens ({step_elapsed:.2f}s)")
    
    print("\n[2/5] Loading holder data...")
    step_start = time.time()
    holders_data = load_holder_data(HOLDERS_PATH)
    step_elapsed = time.time() - step_start
    print(f"  ✅ Loaded holder data for {len(holders_data)} tokens ({step_elapsed:.2f}s)")
    
    print("\n[3/5] Computing holder features...")
    step_start = time.time()
    holder_features_map: Dict[str, HolderFeature] = {}
    for token_addr, holders_list in holders_data.items():
        holder_features_map[token_addr] = compute_holder_features(holders_list)
    step_elapsed = time.time() - step_start
    print(f"  ✅ Computed holder features ({step_elapsed:.2f}s)")
    
    print("\n[4/5] Generating combined features...")
    step_start = time.time()
    feats: List[TokenFeature] = []
    
    for i, tid in enumerate(all_token_ids, 1):
        p_evts = pair_events.get(tid, [])
        
        s_owner = identify_s_owner(p_evts)
        windows = generate_window_features(p_evts, WINDOW_SECONDS, s_owner, token_id_for_log=tid)
        
        if windows:
            # 토큰 주소로 홀더 피처 찾기
            # token_idx가 주소 형태면 그대로 사용, 아니면 target_token_addr 사용
            target_addr = None
            if tid.lower().startswith("0x"):
                target_addr = tid.lower()
            else:
                for e in p_evts:
                    if e.target_token_addr:
                        target_addr = e.target_token_addr
                        break
            
            # 홀더 피처 가져오기 (없으면 빈 피처)
            holder_feat = holder_features_map.get(target_addr) if target_addr else None
            if holder_feat is None:
                holder_feat = HolderFeature(
                    top1_holder_pct=0.0,
                    top5_holder_pct=0.0,
                    top10_holder_pct=0.0,
                    gini_coefficient=0.0,
                    total_holders=0,
                    whale_count=0,
                    whale_total_pct=0.0,
                    small_holders_pct=0.0,
                    holder_balance_std=0.0,
                    holder_balance_cv=0.0,
                    hhi_index=0.0,
                )
            
            feats.append(aggregate_to_token_feature(tid, windows, s_owner, p_evts, holder_feat))
        
        if i % 10 == 0 or i == len(all_token_ids):
            print(f"  Progress: {i}/{len(all_token_ids)} tokens processed", end="\r")
    
    step_elapsed = time.time() - step_start
    print(f"\n  ✅ Generated features for {len(feats)} tokens ({step_elapsed:.2f}s)")
    
    print("\n[5/5] Saving features...")
    step_start = time.time()
    fieldnames = [
        'token_addr_idx', 
        'total_buy_cnt', 
        'total_sell_cnt',
        'total_owner_sell_cnt', 
        'total_non_owner_sell_cnt',
        'imbalance_rate',
        'total_windows', 
        'windows_with_activity',
        'total_burn_events', 
        'total_mint_events',
        's_owner_count', 
        'total_sell_vol', 
        'total_buy_vol',
        'total_owner_sell_vol',
        'total_sell_vol_log',
        'total_buy_vol_log',
        'total_owner_sell_vol_log',
        'liquidity_event_mask', 
        'max_sell_share',
        'unique_sellers', 
        'unique_buyers',
        'consecutive_sell_block_windows',
        'total_sell_block_windows',
        # 홀더 피처
        'top1_holder_pct',
        'top5_holder_pct',
        'top10_holder_pct',
        'gini_coefficient',
        'total_holders',
        'whale_count',
        'whale_total_pct',
        'small_holders_pct',
        'holder_balance_std',
        'holder_balance_cv',
        'hhi_index',
    ]
    
    with open(OUTPUT_PATH, "w", newline="", encoding="utf-8") as fp:
        w = csv.DictWriter(fp, fieldnames=fieldnames)
        w.writeheader()
        for ftr in feats:
            w.writerow({k: getattr(ftr, k) for k in fieldnames})
    
    step_elapsed = time.time() - step_start
    print(f"  ✅ Saved → {OUTPUT_PATH} ({step_elapsed:.2f}s)")
    
    print("\n[📈] Feature Statistics:")
    print(f"  - Total tokens: {len(feats)}")
    if feats:
        bc = [t.total_buy_cnt for t in feats]
        sc = [t.total_sell_cnt for t in feats]
        top1 = [t.top1_holder_pct for t in feats]
        gini = [t.gini_coefficient for t in feats]
        whales = [t.whale_count for t in feats]
        hhi = [t.hhi_index for t in feats]
        
        print(f"\n  📊 Transaction Features:")
        print(f"    - Buy count range: {min(bc)} ~ {max(bc)}")
        print(f"    - Sell count range: {min(sc)} ~ {max(sc)}")
        
        print(f"\n  🐋 Holder Features:")
        print(f"    - Top1 holder % range: {min(top1):.2f}% ~ {max(top1):.2f}%")
        print(f"    - Avg top1 holder %: {sum(top1)/len(top1):.2f}%")
        print(f"    - Gini coefficient range: {min(gini):.3f} ~ {max(gini):.3f}")
        print(f"    - Avg Gini coefficient: {sum(gini)/len(gini):.3f}")
        print(f"    - Max whale count: {max(whales)}")
        print(f"    - Avg whale count: {sum(whales)/len(whales):.2f}")
        print(f"    - HHI index range: {min(hhi):.1f} ~ {max(hhi):.1f}")
        print(f"    - Avg HHI index: {sum(hhi)/len(hhi):.1f}")
    
    # ⏱️ 전체 실행 시간 측정 종료
    total_elapsed = time.time() - start_time
    
    print("\n" + "=" * 70)
    print("✅ Feature extraction completed successfully!")
    print(f"⏱️  Total execution time: {total_elapsed:.2f} seconds ({total_elapsed/60:.2f} minutes)")
    print("💡 Key Insights:")
    print("  - Top1 holder % is the strongest predictor for rug pulls")
    print("  - Gini coefficient shows token distribution inequality")
    print("  - HHI index measures market concentration (higher = more risk)")
    print("  - Whale count indicates large holder risk")
    print("=" * 70)

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"\n❌ Error: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        sys.exit(1)