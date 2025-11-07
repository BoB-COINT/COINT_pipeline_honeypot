"""
Honeypot Detection Pipeline
토큰 주소를 입력받아 전체 분석 파이프라인을 순차적으로 실행합니다.

Usage:
    python honeypot_pipeline.py 0xaaa...aaa [0xbbb...bbb] [...]
    python honeypot_pipeline.py 0xaaa,0xbbb,0xccc

출력 파일:
    result/token_list.json - 모든 토큰 주소 목록
    result/holders.csv - 모든 토큰의 홀더 데이터
    pair_evt.csv - 페어 이벤트 데이터 (루트)
    features_with_holders_v7.csv - 특성 데이터 (루트)
"""

import os
import sys
import json
import shutil
import subprocess
from pathlib import Path
from datetime import datetime


class HoneypotPipeline:
    def __init__(self, token_addresses):
        # 여러 토큰 주소를 리스트로 받음
        if isinstance(token_addresses, str):
            self.token_addresses = [token_addresses.strip()]
        else:
            self.token_addresses = [addr.strip() for addr in token_addresses]

        # 기준 디렉터리
        self.base_dir = Path(__file__).resolve().parent

        # result 디렉터리 - 하나의 통합 폴더
        self.result_dir = self.base_dir / "result"
        self.result_dir.mkdir(parents=True, exist_ok=True)

        # 출력 파일 경로 정의
        # result 폴더: token_list.json, holders.csv 저장
        self.token_list_path = self.result_dir / "token_list.json"
        self.holders_path = self.result_dir / "holders.csv"

        # 루트 디렉토리: 나머지 파일들
        self.pair_evt_path = self.base_dir / "pair_evt.csv"
        self.features_path = self.base_dir / "features_with_holders_v7.csv"

        # 로그 파일
        ts = datetime.now().strftime('%Y%m%d_%H%M%S')
        self.log_file = self.result_dir / f"pipeline_log_{ts}.txt"

    # ---------- 공용 유틸 ----------
    def log(self, message):
        """로그 메시지 출력 및 파일 저장"""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        log_message = f"[{timestamp}] {message}"
        print(log_message)
        with open(self.log_file, 'a', encoding='utf-8') as f:
            f.write(log_message + '\n')

    def _find_first(self, name_globs, search_root=None):
        """글롭 패턴 리스트로 파일을 찾아 최초 1개 경로 반환"""
        root = (search_root or self.base_dir)
        for pat in name_globs:
            for p in root.rglob(pat):
                if p.is_file():
                    return p
        return None

    # ---------- 단계별 실행 ----------
    def validate_token_addresses(self):
        """토큰 주소 유효성 검사"""
        for token_address in self.token_addresses:
            if not token_address.startswith('0x'):
                raise ValueError(f"토큰 주소는 0x로 시작해야 합니다: {token_address}")
            if len(token_address) != 42:
                raise ValueError(f"토큰 주소는 42자여야 합니다. (0x + 40자): {token_address}")
        self.log(f"✓ 토큰 주소 유효성 검사 완료: {len(self.token_addresses)}개")
        for addr in self.token_addresses:
            self.log(f"  - {addr}")

    def step1_save_token_list(self):
        """Step 1: 모든 토큰 주소를 JSON 파일로 저장"""
        self.log("\n" + "="*60)
        self.log("Step 1: 데이터셋 수집 - token_list.json 생성")
        self.log("="*60)

        # 모든 토큰을 하나의 JSON에 저장 (token_idx는 1부터 시작)
        token_data = {addr: idx + 1 for idx, addr in enumerate(self.token_addresses)}
        with open(self.token_list_path, 'w', encoding='utf-8') as f:
            json.dump(token_data, f, indent=2, ensure_ascii=False)

        self.log(f"✓ 토큰 리스트 저장 완료: {self.token_list_path}")
        self.log(f"   총 {len(self.token_addresses)}개의 토큰 주소 저장됨")
        for addr, idx in token_data.items():
            self.log(f"     {addr}: {idx}")
        return True

    def step2_generate_pair_events(self):
        """Step 2: Pair Event 데이터 생성"""
        self.log("\n" + "="*60)
        self.log("Step 2: 원천데이터 생성 - pair_evt.csv")
        self.log("="*60)

        main_pair_script = self.base_dir / "main_pair.py"
        cmd = [sys.executable, str(main_pair_script), str(self.token_list_path)]

        self.log(f"실행 명령: {' '.join(cmd)}")
        result = subprocess.run(cmd, capture_output=True, text=True, cwd=str(self.base_dir))

        if result.returncode != 0:
            if result.stdout: self.log(f"<< STDOUT >>\n{result.stdout}")
            if result.stderr: self.log(f"<< STDERR >>\n{result.stderr}")
            raise RuntimeError("main_pair.py 실행 실패")

        if result.stdout:
            self.log(f"출력:\n{result.stdout}")

        # pair_evt.csv 정규화
        possible_paths = [
            self.pair_evt_path,                         # 루트
            self.result_dir / "pair_evt.csv",           # result/
            self.base_dir / "result" / "pair_evt.csv",  # 명시적
        ]
        found_path = next((p for p in possible_paths if p.exists()), None)
        if found_path is None:
            raise FileNotFoundError("pair_evt.csv 파일을 찾을 수 없습니다. 확인한 경로:\n" +
                                    "\n".join([f"  - {p}" for p in possible_paths]))
        if found_path != self.pair_evt_path:
            self.log(f"pair_evt.csv를 {found_path}에서 {self.pair_evt_path}로 이동")
            found_path.replace(self.pair_evt_path)

        self.log(f"✓ Pair Event 데이터 생성 완료: {self.pair_evt_path}")
        return True

    def step3_fetch_holders(self):
        """Step 3: 홀더 데이터 수집"""
        self.log("\n" + "="*60)
        self.log("Step 3: 홀더 데이터 수집 - holders.csv")
        self.log("="*60)

        holder_fetch_script = self.base_dir / "holder_fetch.py"

        # holder_fetch.py가 요구하는 파일명/위치에 alias 생성 (BASE_DIR/test_honeypot.json)
        alias_json = self.base_dir / "test_honeypot.json"
        try:
            if not self.token_list_path.exists():
                raise FileNotFoundError(f"token_list.json이 없습니다: {self.token_list_path}")

            with open(self.token_list_path, "r", encoding="utf-8") as rf:
                token_map = json.load(rf)
            with open(alias_json, "w", encoding="utf-8") as wf:
                json.dump(token_map, wf, indent=2, ensure_ascii=False)
            self.log(f"✓ alias 생성: {alias_json.name} ← {self.token_list_path.name}")

            # 실행: cwd=BASE_DIR (출력은 BASE_DIR/result/ 이하)
            cmd = [sys.executable, str(holder_fetch_script)]
            self.log(f"실행 명령: {sys.executable} {holder_fetch_script} (cwd={self.base_dir})")
            result = subprocess.run(
                cmd,
                cwd=str(self.base_dir),
                capture_output=True,
                text=True
            )

            if result.stdout:
                self.log("<< STDOUT >>\n" + result.stdout)
            if result.returncode != 0:
                if result.stderr:
                    self.log("<< STDERR >>\n" + result.stderr)
                raise RuntimeError("holder_fetch.py 실행 실패")

            # holders.csv 위치 정규화
            candidate_outputs = [
                self.result_dir / "holders.csv",            # 정상
                self.base_dir / "holders.csv",              # 루트에 생성된 경우
                self.result_dir / "result" / "holders.csv", # result/result/ 에 생성된 경우
            ]
            found = next((p for p in candidate_outputs if p.exists()), None)
            if found is None:
                raise FileNotFoundError("holders.csv를 찾을 수 없습니다. 확인한 경로:\n" +
                                        "\n".join([f"  - {p}" for p in candidate_outputs]))
            if found != self.holders_path:
                self.holders_path.parent.mkdir(parents=True, exist_ok=True)
                self.log(f"holders.csv를 {found} → {self.holders_path} 로 이동")
                found.replace(self.holders_path)

            self.log(f"✓ 홀더 데이터 수집 완료: {self.holders_path}")

        finally:
            try:
                if alias_json.exists():
                    alias_json.unlink()
                    self.log("정리: test_honeypot.json 삭제")
            except Exception:
                pass

        return True

    def step4_generate_features(self):
        """Step 4: 특성 생성 (전처리)"""
        self.log("\n" + "="*60)
        self.log("Step 4: 전처리 - features_with_holders_v7.csv")
        self.log("="*60)

        # 입력 확인
        if not self.holders_path.exists():
            raise FileNotFoundError(f"입력 파일이 없습니다: {self.holders_path}")
        if not self.pair_evt_path.exists():
            raise FileNotFoundError(f"입력 파일이 없습니다: {self.pair_evt_path}")

        gen_feat_script = self.base_dir / "generate_features_addHolders.py"

        # holders.csv를 BASE_DIR로 임시 스테이징 (스크립트가 ./holders.csv를 기대하는 경우 대비)
        staged_holders = self.base_dir / "holders.csv"
        staged_created = False
        if not staged_holders.exists():
            shutil.copy2(self.holders_path, staged_holders)
            staged_created = True
            self.log(f"✓ 임시 복사: {staged_holders} (from {self.holders_path})")

        # UTF-8 강제
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"

        cmd = [sys.executable, "-X", "utf8", str(gen_feat_script)]
        self.log(f"실행 명령: {' '.join(cmd)}")
        result = subprocess.run(
            cmd,
            cwd=str(self.base_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )

        # 임시 파일 정리
        try:
            if staged_created and staged_holders.exists():
                staged_holders.unlink()
                self.log("정리: ./holders.csv 임시 복사본 삭제")
        except Exception:
            pass

        if result.returncode != 0:
            if result.stdout: self.log(f"<< STDOUT >>\n{result.stdout}")
            if result.stderr: self.log(f"<< STDERR >>\n{result.stderr}")
            raise RuntimeError("generate_features_addHolders.py 실행 실패")

        if result.stdout:
            self.log(f"출력:\n{result.stdout}")

        # 출력 정규화
        possible_paths = [
            self.features_path,                                # 루트
            self.result_dir / "features_with_holders_v7.csv",  # result/
        ]
        found_path = next((p for p in possible_paths if p.exists()), None)
        if found_path is None:
            raise FileNotFoundError("features_with_holders_v7.csv 파일을 찾을 수 없습니다. 확인한 경로:\n" +
                                    "\n".join([f"  - {p}" for p in possible_paths]))
        if found_path != self.features_path:
            self.log(f"features_with_holders_v7.csv를 {found_path}에서 {self.features_path}로 이동")
            found_path.replace(self.features_path)

        self.log(f"✓ 특성 생성 완료: {self.features_path}")
        return True

    def step5_predict_honeypot(self):
        """Step 5: Honeypot 예측"""
        self.log("\n" + "="*60)
        self.log("Step 5: Honeypot 예측 실행")
        self.log("="*60)

        # 필수 입력 파일 존재 확인 (features)
        if not self.features_path.exists():
            raise FileNotFoundError(f"특성 파일이 없습니다: {self.features_path}")

        # 스크립트/모델/메타데이터 자동 탐색 (base_dir 아래 어디 있든 찾음)
        predict_script = self._find_first(["predict_honeypot_v2.py"])
        model_path     = self._find_first(["honeypot_model_v*.json"])
        meta_path      = self._find_first(["metadata_v*.json", "metadata_v*.csv", "metadata_v*.yaml", "metadata_v*.yml"])

        missing = []
        if not predict_script: missing.append("predict_honeypot_v2.py")
        if not model_path:     missing.append("모델 파일(honeypot_model_v*.json)")
        if not meta_path:      missing.append("메타데이터(metadata_v*)")
        if missing:
            raise FileNotFoundError("필요 파일을 찾을 수 없습니다: " + ", ".join(missing) +
                                    f"\n검색 기준: {self.base_dir}")

        # UTF-8 환경 강제
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"

        # predict가 상대경로로 모델/메타를 읽는 경우가 많으므로 predict 스크립트 폴더를 cwd로 지정
        cmd = [sys.executable, "-X", "utf8", str(predict_script)]
        self.log(f"실행 명령: {' '.join(cmd)} (cwd={predict_script.parent})")

        result = subprocess.run(
            cmd,
            cwd=str(predict_script.parent),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )

        if result.returncode != 0:
            if result.stdout: self.log(f"<< STDOUT >>\n{result.stdout}")
            if result.stderr: self.log(f"<< STDERR >>\n{result.stderr}")
            raise RuntimeError("predict_honeypot.py 실행 실패")

        if result.stdout:
            self.log(f"출력:\n{result.stdout}")

        self.log("✓ Honeypot 예측 완료")
        return True

    def run(self):
        """전체 파이프라인 실행"""
        try:
            self.log("="*60)
            self.log("Honeypot Detection Pipeline 시작")
            self.log("="*60)
            self.log(f"처리할 토큰 수: {len(self.token_addresses)}개")
            for addr in self.token_addresses:
                self.log(f"  - {addr}")
            self.log(f"결과 디렉토리: {self.result_dir.absolute()}")

            # 토큰 주소 유효성 검사
            self.validate_token_addresses()

            # Step 1: 토큰 리스트 저장
            self.step1_save_token_list()

            # Step 2: Pair Event 생성
            self.step2_generate_pair_events()

            # Step 3: 홀더 데이터 수집
            self.step3_fetch_holders()

            # Step 4: 특성 생성
            self.step4_generate_features()

            # Step 5: Honeypot 예측
            self.step5_predict_honeypot()

            self.log("\n" + "="*60)
            self.log("✓ 전체 파이프라인 완료!")
            self.log("="*60)
            self.log(f"\n생성된 파일:")
            self.log(f"  [result 폴더]")
            self.log(f"    - {self.token_list_path}")
            self.log(f"    - {self.holders_path}")
            self.log(f"  [루트 디렉토리]")
            self.log(f"    - {self.pair_evt_path}")
            self.log(f"    - {self.features_path}")
            self.log(f"\n로그 파일: {self.log_file}")

            return True

        except Exception as e:
            self.log(f"\n✗ 파이프라인 실행 중 오류 발생: {str(e)}")
            self.log(f"로그 파일을 확인하세요: {self.log_file}")
            import traceback
            self.log(f"\n상세 오류:\n{traceback.format_exc()}")
            return False


def main():
    if len(sys.argv) < 2:
        print("Usage: python honeypot_pipeline.py <token_address1> [token_address2] [...]")
        print("\nExamples:")
        print("  # 단일 토큰")
        print("  python honeypot_pipeline.py 0xaaa...aaa")
        print("\n  # 여러 토큰 (공백으로 구분)")
        print("  python honeypot_pipeline.py 0xaaa...aaa 0xbbb...bbb 0xccc...ccc")
        print("\n  # 여러 토큰 (쉼표로 구분)")
        print("  python honeypot_pipeline.py 0xaaa,0xbbb,0xccc")
        print("\n  # 여러 토큰 (혼합)")
        print("  python honeypot_pipeline.py 0xaaa, 0xbbb 0xccc")
        sys.exit(1)

    # 입력된 모든 인자를 합쳐서 쉼표와 공백으로 분리
    raw_input = ' '.join(sys.argv[1:])
    # 쉼표를 공백으로 변환 후 분리
    token_addresses = [addr.strip() for addr in raw_input.replace(',', ' ').split() if addr.strip()]
    
    if not token_addresses:
        print("Error: 최소 하나의 토큰 주소를 입력해야 합니다.")
        sys.exit(1)

    print(f"\n총 {len(token_addresses)}개의 토큰 주소를 처리합니다.")
    print("="*60)
    
    # 모든 토큰을 하나의 파이프라인으로 처리
    pipeline = HoneypotPipeline(token_addresses)
    success = pipeline.run()
    
    # 결과 요약
    print("\n" + "="*60)
    print("파이프라인 처리 완료")
    print("="*60)
    
    if success:
        print(f"\n✓ 성공: {len(token_addresses)}개의 토큰이 성공적으로 처리되었습니다.")
        print(f"\n결과 파일:")
        print(f"  - result/token_list.json")
        print(f"  - result/holders.csv")
        print(f"  - pair_evt.csv")
        print(f"  - features_with_holders_v7.csv")
    else:
        print(f"\n✗ 실패: 파이프라인 실행 중 오류가 발생했습니다.")
        print(f"   로그 파일을 확인하세요: {pipeline.log_file}")
    
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
