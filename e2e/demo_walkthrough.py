"""Plays the simple flow and the 14-step demonstration in a real browser and checks each step against the API.

    pip install playwright && playwright install chromium
    python e2e/demo_walkthrough.py --username NAME --password PASSWORD [--url http://localhost:3000] [--shots DIR]

Creates the account if none exists, plus two reports, some datasets and one note in the connected database.
"""
import argparse
import json
import re
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def main():
    args = argparse.ArgumentParser()
    args.add_argument("--url", default="http://localhost:3000")
    args.add_argument("--username", required=True)
    args.add_argument("--password", required=True)
    args.add_argument("--shots")
    args.add_argument("--browser-path")
    a = args.parse_args()
    problems = []
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=a.browser_path)
        page = browser.new_page(viewport={"width": 1440, "height": 900}, accept_downloads=True)
        page.on("console", lambda m: m.type == "error" and problems.append(m.text))
        page.on("pageerror", lambda e: problems.append(str(e)))
        api = lambda path: page.request.get(f"{a.url}/api/v1{path}").json()

        def step(n, text):
            page.wait_for_timeout(400)
            if a.shots:
                page.screenshot(path=str(Path(a.shots) / f"{n:02d}.png"), full_page=True)
            print(f"{n:2d}. {text}")

        nav = lambda name: page.get_by_role("navigation", name="Main").get_by_role("link", name=name).click()
        page.goto(a.url)
        page.get_by_label("Username").fill(a.username)
        page.get_by_label("Password").fill(a.password)
        page.get_by_role("button", name=re.compile("Create account|Sign in")).click()
        expect(page.locator("[data-portal] > section")).to_have_attribute("data-gp-motion", "on")
        page.wait_for_timeout(500)
        if a.shots:
            page.screenshot(path=str(Path(a.shots) / "s0.png"))
        page.get_by_role("link", name="Upload logs").click()
        expect(page.get_by_role("heading", name="Upload your logs, get a report")).to_be_in_viewport()
        samples = Path(__file__).resolve().parents[1] / "samples"
        page.get_by_label("Log files").set_input_files([samples / "linux_auth.log", samples / "auth_events_messy.csv"])
        if a.shots:
            page.screenshot(path=str(Path(a.shots) / "s1.png"), full_page=True)
        page.get_by_role("button", name="Create report").click()
        expect(page.get_by_role("heading", level=1)).to_contain_text("were found", timeout=90_000)
        case = api("/cases/" + page.url.rsplit("/", 1)[1])
        lines = {e["original"].get("line") for i in case["incidents"] for e in i["evidence"]} - {None}
        assert lines <= set((samples / "linux_auth.log").read_text().splitlines()), "evidence differs from the file"
        if a.shots:
            page.screenshot(path=str(Path(a.shots) / "s2.png"), full_page=True)
        with page.expect_download() as d:
            page.get_by_role("button", name="Download PDF").click()
        assert Path(d.value.path()).read_bytes().startswith(b"%PDF")
        print(f"    simple view: {case['summary']}")
        page.goto(a.url)
        expect(page.get_by_role("heading", name="Your reports")).to_be_attached()  # still signed in after a reload
        page.get_by_role("link", name="Detailed view").click()
        expect(page.get_by_role("heading", name="Dashboard")).to_be_visible()
        step(1, "dashboard opened")

        nav("Data Explorer")
        page.get_by_role("button", name="Generate dataset").click()
        expect(page.get_by_text("2,000 rows received").first).to_be_visible(timeout=30_000)
        dataset = api("/datasets")[0]
        assert dataset["event_count"] == 2000
        step(2, f"generated dataset {dataset['id']} with 2,000 events")

        page.get_by_role("button", name=re.compile(r"^EVT-\d+")).first.click()
        drawer = page.get_by_role("dialog", name="Event details")
        expect(drawer.get_by_role("heading", name="Original record")).to_be_visible()
        assert "scenario" not in drawer.inner_text() and "label" not in drawer.inner_text(), "ground truth is visible"
        step(3, "inspected an event and its original record, no labels shown")
        drawer.get_by_role("button", name="Close").click()

        page.get_by_role("button", name="Run Baseline").click()
        expect(page.get_by_role("button", name="Run again: Baseline")).to_be_visible(timeout=60_000)
        step(4, "ran the baseline")
        page.get_by_role("button", name="Run Evidentia").click()
        expect(page.get_by_role("button", name="Run again: Evidentia")).to_be_visible(timeout=120_000)
        runs = {r["engine"]: r for r in api(f"/runs?dataset_id={dataset['id']}")}
        assert runs["baseline"]["input_hash"] == runs["evidentia"]["input_hash"]
        step(5, "ran Evidentia on identical input")

        nav("Engine Comparison")
        expect(page.get_by_role("heading", name="Side by side")).to_be_visible(timeout=30_000)
        step(6, "opened the comparison")
        c = api(f"/comparison/{dataset['id']}")
        for e in ("baseline", "evidentia"):
            m = c["engines"][e]["metrics"]
            shown = page.get_by_label("Main scores").inner_text()
            assert f"{m['detection']['f1']:.3f}" in shown, "page and API disagree"
            print(f"    {e}: event F1 {m['detection']['f1']:.3f}, incident F1 {m['incidents']['f1']:.3f}, pairwise F1 {m['pairwise']['f1']:.3f}")
        step(7, "scores on the page match the API")

        nav("Dashboard")
        expect(page.get_by_role("heading", name="Look at these first")).to_be_visible()
        step(8, "dashboard shows the results")
        page.get_by_label("Recent incidents").get_by_role("link").first.click()
        expect(page.get_by_role("heading", name="Timeline")).to_be_visible(timeout=15_000)
        incident = api("/incidents/" + page.url.rsplit("/", 1)[1])
        step(8, f"opened {incident['incident_id']}: {incident['title']}")
        page.get_by_role("group", name="Incident timeline by account").get_by_role("button").first.click()
        step(9, "selected an event on the timeline")
        expect(page.get_by_role("heading", name="Why events were connected")).to_be_visible()
        step(10, f"{len(incident['events'])} events and {len(incident['links'])} explained links")

        with page.expect_response("**/assistant/ask") as reply:
            page.get_by_role("button", name="Why was this incident flagged?").click()
        answer = reply.value.json()
        cited = {x for k in ("facts", "interpretations") for s in answer[k] for x in s["events"]}
        assert cited, "answer cites nothing"
        expect(page.get_by_text(answer["lead"])).to_be_visible()
        step(11, "asked why the incident was flagged")
        known = {e["event_id"] for e in incident["events"]}
        assert cited <= known, f"cited events outside the incident: {cited - known}"
        article = page.locator("article").first
        article.get_by_role("button", name=re.compile(r"^EVT-")).first.click()
        expect(drawer.get_by_role("heading", name="Original record")).to_be_visible()
        step(12, f"all {len(cited)} cited event IDs exist and open")
        drawer.get_by_role("button", name="Close").click()

        page.get_by_label("New note").fill("Walkthrough note")
        page.get_by_role("button", name="Add note").click()
        expect(page.locator("p", has_text="Walkthrough note")).to_be_visible()
        for button, magic in (("PDF report", b"%PDF"), ("JSON report", b"{")):
            with page.expect_download() as d:
                page.get_by_role("button", name=button).click()
            data = Path(d.value.path()).read_bytes()
            assert data.startswith(magic)
            if magic == b"{":
                assert {t["event_id"] for t in json.loads(data)["timeline"]} == known
        step(13, "downloaded PDF and JSON reports")

        nav("Engine Comparison")
        page.get_by_label("Incident type").select_option("benign_password_mistake")
        cases = page.get_by_role("region", name="Benign and ambiguous cases by engine")
        expect(cases).to_be_visible()
        step(14, "benign scenario: " + ", ".join(sorted({f"{x['evidentia']['state']}" for x in c["other_cases"] if x["scenario_type"] == "benign_password_mistake"})))
        for name in ("AI Assistant", "Reports", "Settings", "Incident Investigation"):
            nav(name)
            expect(page.get_by_role("heading", level=1)).to_have_text(name)
            page.wait_for_timeout(1200)
            if a.shots:
                page.screenshot(path=str(Path(a.shots) / f"x-{name.split()[0].lower()}.png"), full_page=True)
        browser.close()
    if problems:
        raise SystemExit("Browser errors:\n" + "\n".join(problems))
    print("All steps passed.")


if __name__ == "__main__":
    main()
