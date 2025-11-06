# Honeypot Detection Pipeline

토큰 주소를 입력받아 Honeypot 탐지를 위한 전체 분석 파이프라인을 자동으로 실행하는 스크립트입니다.

## 📋 파이프라인 구조

```
1. 데이터셋 수집
   └─> result/token_list.json

2. 원천데이터 생성
   ├─> main_pair.py 실행
   │   └─> /pair_evt.csv
   └─> holder_fetch.py 실행
       └─> result/holders.csv

3. 전처리
   └─> generate_features_addHolders.py 실행
       └─> /features_with_holders_v7.csv

4. Honeypot 예측
   └─> predict_honeypot.py 실행
       └─> 예측 결과 출력
```

## 🚀 사용법

### 기본 실행

```bash
python pipeline.py 0x1234567890abcdef1234567890abcdef12345678
```

## 📁 출력 파일

모든 출력 파일은 다음과 같이 저장됩니다:

- `result/token_list.json` - 입력된 토큰 주소 (형식: `{"0xaaa...": 0}`)
- `/pair_evt.csv` - 토큰 페어 이벤트 데이터
- `result/holders.csv` - 토큰 홀더 정보
- `/features_with_holders_v7.csv` - 추출된 특성 데이터
- `result/pipeline_log_YYYYMMDD_HHMMSS.txt` - 실행 로그

### token_list.json 형식

```json
{
  "0x21654674a56acd8b213ea44829172d1c877e21a0": 0
}
```

- 키(key): 토큰 주소
- 값(value): 시작 블록 번호 (0 = 처음부터 수집)

## 🔧 필수 파일

파이프라인 실행을 위해 다음 파일들이 필요합니다:

### Python 스크립트
- `main_pair.py`
- `holder_fetch.py`
- `generate_features_addHolders.py`
- `predict_honeypot.py`

### 모델 파일
- `honeypot_model_v12_lime.json`
- `metadata_v12_lime.csv`

### 모듈
- `module/__init__.py`
- `module/TokenPairEventParser.py`

## ⚙️ 각 단계별 세부 사항

### Step 1: 데이터셋 수집
- 사용자가 입력한 토큰 주소를 JSON 형식으로 저장
- 생성 시간과 토큰 개수 메타데이터 포함

### Step 2: 원천데이터 생성
- `main_pair.py`: 토큰 페어 이벤트 파싱
- `holder_fetch.py`: 토큰 홀더 정보 수집

### Step 3: 전처리
- holders.csv와 pair_evt.csv를 입력으로 받아 특성 추출
- ML 모델에 사용될 특성 데이터 생성

### Step 4: Honeypot 예측
- 추출된 특성과 ML 모델을 사용하여 Honeypot 여부 예측

## 🔍 로그 확인

실행 중 모든 로그는 콘솔에 출력되며, 동시에 로그 파일에도 저장됩니다:

```bash
# 로그 파일 위치
result/pipeline_log_YYYYMMDD_HHMMSS.txt
```

## ⚠️ 토큰 주소 형식

- 반드시 `0x`로 시작해야 합니다
- 총 42자여야 합니다 (0x + 40자의 16진수)
- 예: `0x1234567890abcdef1234567890abcdef12345678`

## 🐛 오류 처리

파이프라인 실행 중 오류가 발생하면:
1. 콘솔에 오류 메시지가 출력됩니다
2. 로그 파일에 상세한 오류 정보가 기록됩니다
3. 어느 단계에서 오류가 발생했는지 확인할 수 있습니다

## 🔄 Django 연동

이 파이프라인은 Django 백엔드와 연동되도록 설계되었습니다:

1. 프론트엔드의 검색창에서 토큰 주소 입력
2. Django 백엔드에서 `pipeline.py` 실행
3. `result/` 디렉토리의 결과 파일들을 시각화 도구로 전달

### Django에서 실행 예시

```python
import subprocess

def analyze_token(token_address):
    result = subprocess.run(
        ['python', 'pipeline.py', token_address],
        capture_output=True,
        text=True
    )
    
    if result.returncode == 0:
        # 성공: result/ 디렉토리의 파일들 읽기
        return read_results()
    else:
        # 실패: 오류 처리
        return handle_error(result.stderr)
```

## 📝 참고사항

- 각 단계는 순차적으로 실행되며, 이전 단계의 출력이 다음 단계의 입력이 됩니다
- 중간 단계에서 오류가 발생하면 파이프라인이 중단됩니다