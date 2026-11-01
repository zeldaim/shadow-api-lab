"""여러 scan.json 을 같은 잣대로 비교한다 (도구 비교 트랙 A).

각 scan.json 에서 '찾음'(status_auth 가 FOUND = 404 아님) 경로 집합을 뽑아
  - 도구별 찾은 개수
  - 기준(reference) 대비 차이 (한쪽만 찾은 경로)
  - --truth 를 주면 TP/FP/FN·정밀도·재현율
를 출력한다. analyze.py 의 normalize/FOUND 를 그대로 재사용 → 판정과 같은 기준.

사용:
    python tools/compare_scan.py runs/scan_scanner.json runs/scan_ffuf.json
    python tools/compare_scan.py runs/scan_scanner.json runs/scan_ffuf.json --truth tools/truth_discovery.txt
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import analyze  # noqa: E402  (normalize, FOUND)


def found_set(path):
    with open(path, encoding="utf-8") as f:
        scan = json.load(f)
    s = set()
    for r in scan:
        if r.get("status_auth") in analyze.FOUND:
            s.add(f"{r.get('method','GET')} {analyze.normalize(r['path'])}")
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scans", nargs="+", help="비교할 scan.json 들 (첫 번째가 기준)")
    ap.add_argument("--truth", help="정답지 파일 (한 줄에 'METHOD /정규화된/경로')")
    a = ap.parse_args()

    sets = {os.path.basename(p): found_set(p) for p in a.scans}

    print("=== 도구별 찾은 경로 수 ===")
    for name, s in sets.items():
        print(f"  {name:28} {len(s)}개")

    ref_name = os.path.basename(a.scans[0])
    ref = sets[ref_name]
    for name, s in sets.items():
        if name == ref_name:
            continue
        only_ref = sorted(ref - s)
        only_new = sorted(s - ref)
        print(f"\n=== 차이: {ref_name}(기준) vs {name} ===")
        print(f"  기준만 찾음({len(only_ref)}): " + (", ".join(only_ref) or "-"))
        print(f"  {name}만 찾음({len(only_new)}): " + (", ".join(only_new) or "-"))

    if a.truth:
        with open(a.truth, encoding="utf-8") as f:
            truth = {ln.strip() for ln in f if ln.strip() and not ln.startswith("#")}
        print("\n=== 정답지 대비 (정밀도/재현율) ===")
        print(f"  정답지: {len(truth)}개")
        for name, s in sets.items():
            tp = len(s & truth)
            fp = len(s - truth)
            fn = len(truth - s)
            prec = tp / (tp + fp) if (tp + fp) else 0.0
            rec = tp / (tp + fn) if (tp + fn) else 0.0
            f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
            print(f"  {name:28} TP={tp} FP={fp} FN={fn}  정밀도={prec:.2f} 재현율={rec:.2f} F1={f1:.2f}")
            if fn:
                print(f"      놓침: {', '.join(sorted(truth - s))}")


if __name__ == "__main__":
    main()
