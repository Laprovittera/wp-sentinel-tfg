"""Pipeline planning tests."""

from wpsentinel.core.pipeline import build_plan, PROFILES


def test_normal_plan_has_expected_engines():
    plan = build_plan("normal")
    engines = {i["engine"] for stage in plan for i in stage}
    assert "wpscan" in engines
    assert "custom_wp" in engines
    assert "nuclei" in engines
    assert "katana" in engines
    assert "ffuf" in engines
    assert "dalfox" in engines
    assert "passive_sources" in engines
    assert "subfinder" not in engines


def test_quick_plan_lean():
    plan = build_plan("quick")
    engines = {i["engine"] for stage in plan for i in stage}
    assert "sqlmap" not in engines
    assert "wpscan" in engines


def test_excluded_engines_removed():
    plan = build_plan("normal", excluded=["ffuf", "sqlmap"])
    engines = {i["engine"] for stage in plan for i in stage}
    assert "ffuf" not in engines
    assert "sqlmap" not in engines
    assert "nuclei" in engines


def test_custom_plan_only_selected():
    plan = build_plan("custom", selected=["wpscan", "nuclei"])
    engines = [i["engine"] for stage in plan for i in stage]
    assert engines == ["nuclei", "wpscan"]


def test_deep_plan_has_exactly_one_native_tls_stage():
    # El scanner TLS nativo repone una sola etapa y no depende de comandos externos.
    plan = build_plan("deep")
    assert len(plan) == 13
    assert sum(
        item["engine"] == "tls_config" for stage in plan for item in stage
    ) == 1
    assert plan[-1] == [
        {"engine": "dalfox"}, {"engine": "sqlmap"}, {"engine": "sstimap"}
    ]


def test_tls_config_runs_in_normal_and_deep_but_not_quick():
    plans = {
        profile: {item["engine"] for stage in build_plan(profile) for item in stage}
        for profile in ("quick", "normal", "deep")
    }
    assert "tls_config" not in plans["quick"]
    assert "tls_config" in plans["normal"]
    assert "tls_config" in plans["deep"]


def test_all_profiles_defined():
    assert set(PROFILES.keys()) == {"quick", "normal", "deep", "custom"}
