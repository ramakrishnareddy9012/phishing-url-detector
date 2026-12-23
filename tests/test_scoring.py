from phishing_detector.scoring import score


def test_score_is_capped():
    verdict = score("http://paypal.com@192.168.1.1:8081/verify%2faccount?password=x")
    assert 0 <= verdict.score <= 100


def test_obvious_phishing_is_likely_phishing():
    verdict = score("http://paypal.com.secure-login.tk/verify/account")
    assert verdict.score >= 50
    assert verdict.level == "likely phishing"


def test_legit_url_scores_low():
    verdict = score("https://www.paypal.com/in/signin")
    assert verdict.score < 20
    assert verdict.level == "low risk"


def test_university_url_scores_low():
    verdict = score("https://adityauniversity.in/examination/results")
    assert verdict.score < 20


def test_explain_lists_signals():
    text = score("http://bit.ly/abc").explain()
    assert "score" in text
    assert "url_shortener" in text


def test_json_shape():
    payload = score("http://192.168.0.1/login").as_dict()
    assert set(payload) == {"url", "score", "level", "signals"}
    assert payload["signals"][0]["weight"] > 0
