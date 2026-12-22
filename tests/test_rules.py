"""Team rules (rules.py): what they may and may not do to a verdict."""
import functools
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import history  # noqa: E402
import merchant_check as m  # noqa: E402
import rules  # noqa: E402


def own_folder(fn):
    """Every test gets its own empty folder: the analyst's real rules and history are never touched."""
    @functools.wraps(fn)
    def run():
        real = history.history_dir
        with tempfile.TemporaryDirectory(prefix="mc_rules_") as d:
            history.history_dir = lambda: Path(d)
            try:
                fn()
            finally:
                history.history_dir = real
    return run


def refused(fn):
    try:
        fn()
    except rules.RuleError:
        return True
    return False


def rule(action="points", points=10, name="test", conds=(("domain", "contains", "shop"),)):
    return {"name": name, "action": action, "points": points,
            "conditions": [{"field": f, "op": o, "value": v} for f, o, v in conds]}


def check(domain="myshop.com", html="<title>My shop</title><p>Hello</p>", findings=(), age=2000):
    c = m.Check(domain)
    c.data.update(html=html, title="My shop", age_days=age, feed_hits=[])
    for p, t in findings:
        c.add(p, t)
    rules.apply(c)
    c.score()
    return c


@own_folder
def test_points_and_suspicious_rules_never_make_phishing():
    rules.save(rule("suspicious", name="a"))
    for n in range(4):
        rules.save(rule(points=25, name=f"p{n}"))
    c = check(age=10, findings=[(25, "Domen çox gəncdir: 10 gün")])
    assert c.verdict.startswith("⚠"), (c.verdict, c.findings)
    assert sum(p for p, t in c.findings if t.startswith(rules.PREFIX)) == 30 + rules.MAX_POINTS


@own_folder
def test_exact_block_is_phishing_and_covers_only_that_domain():
    rules.save(rule("phishing", conds=(("domain", "is", "https://www.myshop.com/pay"),)))
    assert check().verdict.startswith("❌")
    assert check("pay.myshop.com").verdict.startswith("❌")
    assert not check("notmyshop.com").verdict.startswith("❌")


@own_folder
def test_trusted_drops_weak_signs_but_not_a_blacklist():
    rules.save(rule("trusted", conds=(("domain", "is", "myshop.com"),)))
    weak = [(10, "a"), (15, "b"), (10, "c")]
    assert check(findings=weak).verdict.startswith("✅")
    assert check(findings=weak + [(60, "Domen açıq phishing bazalarında var: x")]).verdict.startswith("❌")


BAD = [
    rule(name=""), rule(conds=()), rule(points=60), rule(points=0), rule("trusted"), rule("phishing"),
    rule("trusted", conds=(("domain", "is", "com"),)), rule("phishing", conds=(("domain", "is", "pages.dev"),)),
    rule("trusted", conds=(("domain", "is", "co.uk"),)),
    rule(conds=(("domain", "contains", "a"),)), rule(conds=(("age", "lt", "x"),)), rule(conds=(("nope", "is", "x"),)),
    rule("run", conds=(("domain", "is", "a.com"),)), "text", None]


@own_folder
def test_bad_rules_are_refused():
    for bad in BAD:
        assert refused(lambda: rules.save(bad)), bad
    assert not rules.rules_file().exists()


@own_folder
def test_unknown_facts_never_match():
    f = rules.facts(m.Check("x.com"))
    for field, op, v in (("age", "lt", "30"), ("card_form", "no", ""), ("text", "not_contains", "abc"), ("psp", "is", "x")):
        assert not rules.matches(rules.clean(rule(conds=((field, op, v),))), f), field


@own_folder
def test_page_conditions_and_azerbaijani_letters():
    page = "<p>Zəmanətli QAZANC, ödəniş</p><input name='cardnumber'><script>var secretword=1</script>"
    c = m.Check("a.com")
    c.data["html"] = page
    f = rules.facts(c)
    assert rules.matches(rules.clean(rule(conds=(("text", "contains", "zemanetli qazanc"), ("card_form", "yes", "")))), f)
    assert not rules.matches(rules.clean(rule(conds=(("text", "contains", "secretword"),))), f)


@own_folder
def test_word_does_not_match_inside_another_word():
    r = rules.clean(rule(conds=(("domain", "word", "bank"),)))
    assert rules.matches(r, rules.facts(m.Check("my-bank.com"))) and not rules.matches(r, rules.facts(m.Check("bankrate.com")))


@own_folder
def test_ready_made_rules_skip_established_sites():
    page = "<p>guaranteed profit, recover your lost money</p><input name='cardnumber'><input type='password'>"
    c = check("my-secure-card-bank.top", page, age=3000)
    assert not c.data.get("rule_hits"), c.data.get("rule_hits")
    young = check("my-secure-card-bank.top", page, age=5)
    assert young.data["rule_hits"] and not [x for x in young.failed if "Qaydalar" in x]


@own_folder
def test_edit_switch_and_delete():
    r = rules.save(rule())
    rules.save(dict(r, name="new name"))
    rules.set_on(r["id"], False)
    rules.set_on("b-card", False)
    got = {x["id"]: x for x in rules.load()}
    assert got[r["id"]]["name"] == "new name" and not got[r["id"]]["on"] and not got["b-card"]["on"]
    rules.set_on("b-card", True)
    rules.delete(r["id"])
    got = {x["id"]: x for x in rules.load()}
    assert r["id"] not in got and got["b-card"]["on"]


@own_folder
def test_damaged_file_is_reported_and_never_overwritten():
    rules.rules_file().write_text("{broken", encoding="utf-8")
    assert refused(lambda: rules.save(rule()))
    assert rules.rules_file().read_text(encoding="utf-8") == "{broken"
    c = check()
    assert any("Qaydalar" in x for x in c.failed)


@own_folder
def test_hand_edited_bad_rule_is_ignored():
    rules.rules_file().write_text(json.dumps({"rules": [rule("trusted"), {"x": 1}, 5], "off": 3}), encoding="utf-8")
    assert [r for r in rules.load() if not r["builtin"]] == []


@own_folder
def test_card_number_is_not_saved():
    rules.save(rule(name="kart 4111 1111 1111 1111", conds=(("text", "contains", "4111111111111111 abc"),)))
    raw = rules.rules_file().read_text(encoding="utf-8")
    assert "4111111111111111" not in raw.replace(" ", "")


@own_folder
def test_rule_can_be_tried_on_saved_results():
    c = check(html="<input name='cardnumber'>")
    c.data["html"] = "x" * 10
    name = history.save_result(c)
    rec = {"domain": c.domain, "result": name, "verdict": c.verdict}
    real, history.load = history.load, lambda *a, **k: [rec]
    try:
        n, hits, skipped = rules.try_on_history(rule(conds=(("card_form", "yes", ""),)))
    finally:
        history.load = real
    assert (n, [d for d, _ in hits], skipped) == (1, ["myshop.com"], False)


@own_folder
def test_descriptions_are_translated():
    import i18n
    left = set("əğışƏĞİŞ")
    for b in rules.BUILTIN:
        r = rules.clean(b)
        labels = rules.describe(dict(r, conditions=[dict(c, value="") for c in r["conditions"]]))
        for lang in ("en", "ru"):
            for text in (r["name"], labels):
                assert not left & set(i18n.tr(text, lang)), (lang, i18n.tr(text, lang))
