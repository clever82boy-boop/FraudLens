from app.analyzers.impersonation import analyze_impersonation


# ============================================================
# OFFICIAL DOMAINS MUST NOT BE FLAGGED
# ============================================================

def test_paypal_official_domain_is_clean():
    result = analyze_impersonation(
        "https://paypal.com"
    )

    assert result["suspicious"] is False
    assert result["brand"] is None
    assert result["score"] == 0


def test_google_official_domain_is_clean():
    result = analyze_impersonation(
        "https://google.com"
    )

    assert result["suspicious"] is False
    assert result["brand"] is None
    assert result["score"] == 0


# ============================================================
# LEGITIMATE SUBDOMAINS MUST NOT BE FLAGGED
# ============================================================

def test_legitimate_paypal_subdomain_is_clean():
    result = analyze_impersonation(
        "https://login.paypal.com"
    )

    assert result["suspicious"] is False
    assert result["brand"] is None
    assert result["score"] == 0


def test_legitimate_google_subdomain_is_clean():
    result = analyze_impersonation(
        "https://accounts.google.com"
    )

    assert result["suspicious"] is False
    assert result["brand"] is None
    assert result["score"] == 0


# ============================================================
# BRAND + SUSPICIOUS TERMS
# ============================================================

def test_paypal_login_impersonation():
    result = analyze_impersonation(
        "https://paypal-login.example.com"
    )

    assert result["suspicious"] is True
    assert result["brand"] == "paypal"
    assert result["score"] >= 30


def test_google_login_impersonation():
    result = analyze_impersonation(
        "https://google-login.example.com"
    )

    assert result["suspicious"] is True
    assert result["brand"] == "google"
    assert result["score"] >= 30


def test_microsoft_verify_impersonation():
    result = analyze_impersonation(
        "https://microsoft-verify.example.com"
    )

    assert result["suspicious"] is True
    assert result["brand"] == "microsoft"
    assert result["score"] >= 30


# ============================================================
# LOOKALIKE DOMAINS
# ============================================================

def test_paypal_lookalike_is_detected():
    result = analyze_impersonation(
        "https://paypa1.example.com"
    )

    assert result["suspicious"] is True
    assert result["brand"] == "paypal"
    assert result["score"] >= 40


def test_google_lookalike_is_detected():
    result = analyze_impersonation(
        "https://g00gle.example.com"
    )

    assert result["suspicious"] is True
    assert result["brand"] == "google"
    assert result["score"] >= 40


# ============================================================
# USER-INFO DECEPTION
# ============================================================

def test_google_userinfo_deception():
    result = analyze_impersonation(
        "https://www.google.com@evil.example"
    )

    assert result["suspicious"] is True
    assert result["brand"] == "google"
    assert result["score"] >= 40


def test_paypal_userinfo_deception():
    result = analyze_impersonation(
        "https://paypal.com@evil.example"
    )

    assert result["suspicious"] is True
    assert result["brand"] == "paypal"
    assert result["score"] >= 40


# ============================================================
# BRAND IN PATH SHOULD NOT AUTOMATICALLY TRIGGER
# ============================================================

def test_brand_in_path_is_not_automatically_impersonation():
    result = analyze_impersonation(
        "https://example.com/paypal/login"
    )

    assert result["suspicious"] is False
    assert result["brand"] is None
    assert result["score"] == 0


def test_google_in_path_is_not_automatically_impersonation():
    result = analyze_impersonation(
        "https://example.com/google/login"
    )

    assert result["suspicious"] is False
    assert result["brand"] is None
    assert result["score"] == 0
