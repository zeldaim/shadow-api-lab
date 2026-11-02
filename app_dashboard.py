"""실시간 Shadow/Zombie API 통합 대시보드 (Streamlit).

실행:
    streamlit run app_dashboard.py

기능
  - 자동 갱신(새로고침 주기 선택) → 미러링 로그가 쌓이면 숫자가 올라간다 (관제 화면 느낌)
  - KPI 카드 · 연관성(명세·스캔·미러링·SBOM) · 위험 순위 막대
  - 규칙 기반 보고서를 화면에서 보고 .md 로 다운로드
  - LLM 보고서 버튼 — 수치만 Claude API 로 보내 경영진용 문장형 보고서 생성 → 화면 표시 + .md 다운로드
    (ANTHROPIC_API_KEY 있을 때. 세션에 보관해 자동 갱신돼도 유지)

입력은 analyze.py 와 같다. 사이드바에서 경로를 바꾼다.
"""
import glob
import os
import sys

import streamlit as st

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools"))
import analyze       # noqa: E402
import dashboard as D  # noqa: E402  (build_rows, parse_sbom_summary, risk, render_report)

st.set_page_config(page_title="Shadow API 통합 대시보드", layout="wide")

LAB = os.path.dirname(os.path.abspath(__file__))


def latest_run():
    runs = sorted(glob.glob(os.path.join(LAB, "runs", "*")), reverse=True)
    return runs[0] if runs else ""


# ---------- 사이드바 ----------
st.sidebar.header("입력")
run = st.sidebar.text_input("run 폴더", latest_run())
http_log = st.sidebar.text_input("http.log", os.path.join(run, "zeek", "http.log"))
scan = st.sidebar.text_input("scan.json", os.path.join(run, "scan.json"))
inv_dir = st.sidebar.text_input("인벤토리 폴더", os.path.join(LAB, "inventory"))
sbom = st.sidebar.text_input("SBOM summary.md (선택)",
                             os.path.join(LAB, "sbom", "summary.md"))
sbom_cdx = st.sidebar.text_input("SBOM CycloneDX JSON (그래프, 선택)",
                                 os.path.join(LAB, "sample", "sbom", "team_one-image.cdx.json"))
sbom_grype = st.sidebar.text_input("Grype JSON (취약 색칠, 선택)",
                                   os.path.join(LAB, "sample", "sbom", "team_one-image.grype.json"))
exclude_ua = st.sidebar.text_input("제외할 UA (스캐너)", "lab-scanner")
title = st.sidebar.text_input("제목", "Shadow API 통합 대시보드")

st.sidebar.markdown("---")
auto = st.sidebar.checkbox("자동 갱신", value=True)
period = st.sidebar.select_slider("갱신 주기(초)", [2, 5, 10, 30, 60], value=5)
if auto:
    try:
        st.autorefresh(interval=period * 1000, key="tick")  # 신버전
    except Exception:
        try:
            from streamlit_autorefresh import st_autorefresh
            st_autorefresh(interval=period * 1000, key="tick")
        except Exception:
            st.sidebar.caption("자동 갱신 모듈이 없어요. 'R' 로 수동 새로고침 하세요.")

inv_paths = sorted(glob.glob(os.path.join(inv_dir, "*.ndjson"))) if os.path.isdir(inv_dir) else []


# ---------- 데이터 ----------
st.title(title)
if not (os.path.exists(http_log) and os.path.exists(scan) and inv_paths):
    st.warning("입력 파일을 찾을 수 없어요. 사이드바에서 경로를 확인하세요.")
    st.stop()

rows, inv, http, scanned, trap, non_api = D.build_rows(http_log, scan, inv_paths, [exclude_ua] if exclude_ua else [])
sbom_data = D.parse_sbom_summary(sbom) if os.path.exists(sbom) else None
n_api_obs = len(http) - non_api
import collections
cnt = collections.Counter(r["cls"] for r in rows)

# ---------- KPI 카드 ----------
c = st.columns(6)
c[0].metric("명세", len(inv))
c[1].metric("관측(미러링)", n_api_obs)
c[2].metric("스캔", len(scanned))
c[3].metric("Shadow", cnt.get("shadow", 0))
c[4].metric("Zombie", cnt.get("zombie", 0))
c[5].metric("부품 Critical", (sbom_data["sev"].get("Critical", "-") if sbom_data and sbom_data["sev"] else "-"))

st.caption(f"연관성:  명세 {len(inv)}  →  스캔 {len(scanned)} + 미러링 {n_api_obs} + "
           f"SBOM {(sbom_data['sev'].get('Critical','-') if sbom_data and sbom_data['sev'] else '-')}C  =  위험 순위")

# ---------- 위험 순위 ----------
ranked = sorted([r for r in rows if r["cls"] != "documented"], key=lambda r: D.risk(r, sbom_data), reverse=True)
st.subheader("위험 순위 (Shadow · Zombie)")
if ranked:
    table = [{
        "분류": r["cls"], "엔드포인트": r["key"], "상태": r["state"],
        "호출": r["n"], "최대ID": r["max_ids"] or "", "스캔(무인증/인증)": r["scan"],
        "위험도": D.risk(r, sbom_data),
    } for r in ranked]
    st.dataframe(table, use_container_width=True, hide_index=True,
                 column_config={"위험도": st.column_config.ProgressColumn("위험도", min_value=0, max_value=100, format="%d")})
else:
    st.info("Shadow · Zombie 없음")

if trap:
    st.warning(f"스캔 함정 {len(trap)}개 — 토큰 없이는 '있음'처럼 보이지만 토큰 들면 404: "
               + ", ".join(f"`{t['path']}`" for t in trap[:10]))

# ---------- 부품 의존성 그래프 (SBOM) ----------
if os.path.exists(sbom_cdx):
    import streamlit.components.v1 as components
    import sbom_graph as SG  # tools/sbom_graph.py
    st.subheader("부품 의존성 그래프 (SBOM)")
    grype_in = sbom_grype if os.path.exists(sbom_grype) else None
    full = SG.build_graph(sbom_cdx, grype_in)
    # 취약 부품을 심각도 순으로 맨 앞에, 나머지는 이름순
    vuln_first = sorted((c for c in full["nodes"] if not c.get("root")),
                        key=lambda c: (SG.SEV_ORDER.index(c["sev"]) if c["sev"] else 99, c["name"]))
    names = list(dict.fromkeys(c["name"] for c in vuln_first))
    f1, f2 = st.columns([2, 1])
    focus = f1.selectbox("이 부품을 누가 끌고 왔나 (상위 경로만 보기)", ["(전체)"] + names)
    only_vuln = f2.toggle("취약 부품 + 상위 경로만", value=False, disabled=not grype_in)
    g = (SG.build_graph(sbom_cdx, grype_in, only_vuln, None if focus == "(전체)" else focus)
         if (only_vuln or focus != "(전체)") else full)
    s = g["stats"]
    st.caption(f"부품 {s['components']} · 관계 {s['edges']} · 취약 부품 {s['vulnerable']} "
               + (" ".join(f"{k} {v}" for k, v in s["by_sev"].most_common()) if s["grype"]
                  else "· Grype JSON 없음 → 색칠 없이 관계만 표시"))
    components.html(SG.render_html(g, height=600), height=640)

# ---------- 보고서 ----------
st.subheader("자동 보고서")
import datetime
gen = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
report = D.render_report(title, rows, inv, http, scanned, trap, non_api, sbom_data, gen)
st.download_button("규칙 기반 보고서 (.md) 다운로드", report, file_name="report.md", mime="text/markdown")

b1, b2 = st.columns([1, 3])
if b1.button("LLM 보고서 생성 (Claude)"):
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        b2.info("환경변수 ANTHROPIC_API_KEY 가 없어요. 폐쇄망이면 수치만 복사해 밖에서 생성하세요.")
    else:
        try:
            import anthropic
            client = anthropic.Anthropic(api_key=key)
            with st.spinner("Claude 가 경영진 보고서 작성 중..."):
                msg = client.messages.create(
                    model="claude-sonnet-5-5", max_tokens=1500,
                    messages=[{"role": "user", "content":
                               "아래는 API 자산 점검 수치다. 경영진용 한국어 보안 보고서를 써라. "
                               "Shadow/Zombie 위험, SBOM 취약 부품, 권고, 우선순위 중심.\n\n" + report}])
            # 세션에 보관 → 자동 갱신돼도 안 사라지고, 다운로드도 가능
            st.session_state["llm_report"] = msg.content[0].text
            st.session_state["llm_report_at"] = gen
        except Exception as e:
            b2.error(f"LLM 호출 실패: {e}")

# 생성된 LLM 보고서 표시 + .md 다운로드 (자동 갱신에도 유지)
llm = st.session_state.get("llm_report")
if llm:
    st.markdown("#### 🤖 LLM 보고서 (Claude)")
    st.caption(f"생성 {st.session_state.get('llm_report_at', '')}")
    st.download_button("LLM 보고서 (.md) 다운로드", llm,
                       file_name="llm_report.md", mime="text/markdown")
    st.markdown(llm)

with st.expander("규칙 기반 보고서 미리보기"):
    st.markdown(report)

st.caption(f"생성 {gen} · 자동 갱신 {'켜짐' if auto else '꺼짐'}")
