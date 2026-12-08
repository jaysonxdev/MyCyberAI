"""Simulated Android Security Labs.

All labs operate strictly on synthetic, inert test fixtures.
Zero live host execution, zero ADB execution, zero device connections.
Every fixture is explicitly watermarked:
[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]
"""

import re
from typing import Dict, List, Optional, Any
from .models import LabExercise, LabSubmission, LabResult


SIMULATION_NOTICE = "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]"

LAB_REGISTRY: Dict[str, LabExercise] = {}


def _register_lab(lab: LabExercise):
    LAB_REGISTRY[lab.lab_id] = lab


# 1. Debuggable Leak Lab
_register_lab(LabExercise(
    lab_id="sim_debuggable_leak",
    title="Lab 1: Inspecting a Debuggable Production Build",
    difficulty="Beginner",
    scenario=(
        "You are reviewing the release candidate APK for a fintech company. "
        "During manifest inspection, you suspect that the developer left debugging flags active."
    ),
    inert_fixture_manifest=(
        f"<!-- {SIMULATION_NOTICE} -->\n"
        "<manifest xmlns:android='http://schemas.android.com/apk/res/android' package='com.bank.secure'>\n"
        "    <application\n"
        "        android:label='SecureBank'\n"
        "        android:debuggable='true'\n"
        "        android:allowBackup='false'>\n"
        "        <activity android:name='.MainActivity' android:exported='true'>\n"
        "            <intent-filter>\n"
        "                <action android:name='android.intent.action.MAIN'/>\n"
        "                <category android:name='android.intent.category.LAUNCHER'/>\n"
        "            </intent-filter>\n"
        "        </activity>\n"
        "    </application>\n"
        "</manifest>"
    ),
    inert_fixture_code=(
        f"// {SIMULATION_NOTICE}\n"
        "package com.bank.secure;\n"
        "public class MainActivity extends Activity {\n"
        "    private String sessionToken = 'sess_live_9981240192';\n"
        "    @Override protected void onCreate(Bundle savedInstanceState) {\n"
        "        super.onCreate(savedInstanceState);\n"
        "        // When debuggable=true, jdb can attach and read sessionToken directly from heap\n"
        "    }\n"
        "}"
    ),
    objectives=[
        "Identify the dangerous application attribute in AndroidManifest.xml.",
        "Explain the technical impact of this attribute on a production release.",
        "Provide the specific code change required to remediate this finding."
    ],
    hints=[
        "Inspect the <application> tag attributes.",
        "Think about what tools like JDB (Java Debugger) can do when this flag is active."
    ],
    solution_criteria={
        "flaw_keyword": "debuggable",
        "attribute_fix": "android:debuggable='false'",
        "impact_keyword": "debugger"
    }
))


# 2. Exported Broadcast Receiver Lab
_register_lab(LabExercise(
    lab_id="sim_exported_receiver",
    title="Lab 2: Identifying an Unprotected Exported BroadcastReceiver",
    difficulty="Intermediate",
    scenario=(
        "An e-commerce application processes coupon updates via a system broadcast receiver. "
        "Your goal is to inspect the receiver's declaration and intent handling to determine if unauthorized apps can trigger it."
    ),
    inert_fixture_manifest=(
        f"<!-- {SIMULATION_NOTICE} -->\n"
        "<manifest xmlns:android='http://schemas.android.com/apk/res/android' package='com.shop.deals'>\n"
        "    <application android:label='SuperShop' android:debuggable='false'>\n"
        "        <receiver\n"
        "            android:name='.CouponReceiver'\n"
        "            android:exported='true'>\n"
        "            <intent-filter>\n"
        "                <action android:name='com.shop.deals.APPLY_PROMO'/>\n"
        "            </intent-filter>\n"
        "        </receiver>\n"
        "    </application>\n"
        "</manifest>"
    ),
    inert_fixture_code=(
        f"// {SIMULATION_NOTICE}\n"
        "package com.shop.deals;\n"
        "public class CouponReceiver extends BroadcastReceiver {\n"
        "    @Override public void onReceive(Context context, Intent intent) {\n"
        "        String promoCode = intent.getStringExtra('code');\n"
        "        int discountPercent = intent.getIntExtra('discount', 0);\n"
        "        // Directly applies arbitrary discount without caller verification\n"
        "        DiscountManager.applyGlobalDiscount(promoCode, discountPercent);\n"
        "    }\n"
        "}"
    ),
    objectives=[
        "Identify why CouponReceiver is vulnerable to external spoofing.",
        "Explain how an unauthorized app on the device can exploit this receiver.",
        "Propose remediation using either android:exported='false' or custom signature permissions."
    ],
    hints=[
        "Check android:exported on the <receiver> tag.",
        "Look at whether CouponReceiver checks the caller's identity or signature."
    ],
    solution_criteria={
        "flaw_keyword": "exported",
        "remediation_keyword": "permission",
        "component": "CouponReceiver"
    }
))


# 3. Cleartext Traffic Lab
_register_lab(LabExercise(
    lab_id="sim_cleartext_traffic",
    title="Lab 3: Analyzing Insecure Cleartext HTTP Traffic",
    difficulty="Beginner",
    scenario=(
        "A healthcare records app was recently migrated from an old backend. "
        "Check whether network traffic is adequately protected against Wi-Fi interception."
    ),
    inert_fixture_manifest=(
        f"<!-- {SIMULATION_NOTICE} -->\n"
        "<manifest xmlns:android='http://schemas.android.com/apk/res/android' package='com.health.vitals'>\n"
        "    <uses-permission android:name='android.permission.INTERNET'/>\n"
        "    <application\n"
        "        android:label='HealthVitals'\n"
        "        android:debuggable='false'\n"
        "        android:usesCleartextTraffic='true'>\n"
        "        <activity android:name='.VitalsActivity' android:exported='true'/>\n"
        "    </application>\n"
        "</manifest>"
    ),
    inert_fixture_code=(
        f"// {SIMULATION_NOTICE}\n"
        "package com.health.vitals;\n"
        "public class NetworkClient {\n"
        "    // Cleartext URL endpoint transmitting medical vitals\n"
        "    private static final String API_URL = 'http://api.healthvitals-cloud.net/v1/patient/records';\n"
        "    public void sendData(String patientId, String vitalsJson) {\n"
        "        // Transmits unencrypted patient vitals over plain HTTP\n"
        "    }\n"
        "}"
    ),
    objectives=[
        "Identify the manifest attribute allowing cleartext communication.",
        "Identify the insecure URL protocol in the network client code.",
        "Describe how an attacker on public Wi-Fi can intercept patient vitals."
    ],
    hints=[
        "Look at usesCleartextTraffic in the manifest.",
        "Check http:// vs https:// in API_URL."
    ],
    solution_criteria={
        "flaw_keyword": "usescleartexttraffic",
        "protocol": "http",
        "fix_keyword": "https"
    }
))


# 4. Insecure Backup Lab
_register_lab(LabExercise(
    lab_id="sim_insecure_backup",
    title="Lab 4: Detecting Insecure Application Backup Configuration",
    difficulty="Intermediate",
    scenario=(
        "A cryptocurrency wallet app stores encrypted seed phrases in shared preferences. "
        "Determine whether an attacker with physical or ADB access can extract the wallet data without root."
    ),
    inert_fixture_manifest=(
        f"<!-- {SIMULATION_NOTICE} -->\n"
        "<manifest xmlns:android='http://schemas.android.com/apk/res/android' package='com.crypto.vault'>\n"
        "    <application\n"
        "        android:label='CryptoVault'\n"
        "        android:debuggable='false'\n"
        "        android:allowBackup='true'>\n"
        "        <activity android:name='.WalletActivity' android:exported='true'/>\n"
        "    </application>\n"
        "</manifest>"
    ),
    inert_fixture_code=(
        f"// {SIMULATION_NOTICE}\n"
        "package com.crypto.vault;\n"
        "public class WalletStorage {\n"
        "    public void saveKeys(Context ctx, String walletSeed) {\n"
        "        SharedPreferences prefs = ctx.getSharedPreferences('vault_data', Context.MODE_PRIVATE);\n"
        "        prefs.edit().putString('wallet_seed', walletSeed).apply();\n"
        "        // allowBackup='true' allows `adb backup -f backup.ab com.crypto.vault`\n"
        "    }\n"
        "}"
    ),
    objectives=[
        "Find the manifest configuration permitting ADB backup extraction.",
        "Identify the command line tool used to dump the app's sandboxed data.",
        "State the remediation to protect sensitive local wallet storage."
    ],
    hints=[
        "Check the allowBackup attribute.",
        "Recall what `adb backup` does on unlocked developer phones."
    ],
    solution_criteria={
        "flaw_keyword": "allowbackup",
        "tool_keyword": "adb",
        "remediation_keyword": "false"
    }
))


# 5. Hardcoded Secrets Lab
_register_lab(LabExercise(
    lab_id="sim_hardcoded_secrets",
    title="Lab 5: Finding Hardcoded API Secrets in Code Assets",
    difficulty="Beginner",
    scenario=(
        "A ride-sharing application uses cloud messaging and payment APIs. "
        "Review the decompiled client code for embedded credentials."
    ),
    inert_fixture_manifest=(
        f"<!-- {SIMULATION_NOTICE} -->\n"
        "<manifest xmlns:android='http://schemas.android.com/apk/res/android' package='com.ride.swift'>\n"
        "    <application android:label='SwiftRide' android:debuggable='false'>\n"
        "        <activity android:name='.MapActivity' android:exported='true'/>\n"
        "    </application>\n"
        "</manifest>"
    ),
    inert_fixture_code=(
        f"// {SIMULATION_NOTICE}\n"
        "package com.ride.swift;\n"
        "public class ApiConfig {\n"
        "    public static final String AWS_KEY = 'AKIAIOSFODNN7EXAMPLE';\n"
        "    public static final String STRIPE_SECRET = 'sk_live_EXAMPLE_FAKE_KEY_DO_NOT_USE';\n"
        "    public static final String FIREBASE_URL = 'https://swiftride-demo.firebaseio.com';\n"
        "}"
    ),
    objectives=[
        "Identify the hardcoded secret keys in ApiConfig.",
        "Explain why placing secrets in client-side code is insecure even with obfuscation.",
        "Recommend a secure architecture for secret management."
    ],
    hints=[
        "Look for AWS and Stripe API keys in the source snippet.",
        "Remember that decompilers like JADX recover plaintext strings easily."
    ],
    solution_criteria={
        "flaw_keyword": "secret",
        "key_found": "sk_live",
        "architecture_fix": "backend"
    }
))


# 6. Insecure Content Provider Lab
_register_lab(LabExercise(
    lab_id="sim_insecure_provider",
    title="Lab 6: Content Provider Without Access Control",
    difficulty="Advanced",
    scenario=(
        "A customer management application stores contact records in a SQLite database "
        "exposed through a ContentProvider. Audit its access controls and SQL query handling."
    ),
    inert_fixture_manifest=(
        f"<!-- {SIMULATION_NOTICE} -->\n"
        "<manifest xmlns:android='http://schemas.android.com/apk/res/android' package='com.crm.contacts'>\n"
        "    <application android:label='CRMPro' android:debuggable='false'>\n"
        "        <provider\n"
        "            android:name='.CustomerProvider'\n"
        "            android:authorities='com.crm.contacts.provider'\n"
        "            android:exported='true'/>\n"
        "    </application>\n"
        "</manifest>"
    ),
    inert_fixture_code=(
        f"// {SIMULATION_NOTICE}\n"
        "package com.crm.contacts;\n"
        "public class CustomerProvider extends ContentProvider {\n"
        "    private SQLiteDatabase db;\n"
        "    @Override public Cursor query(Uri uri, String[] proj, String sel, String[] args, String sort) {\n"
        "        // No permission checks; exported=true; SQL injection risk if sel is raw string\n"
        "        return db.rawQuery('SELECT * FROM customers WHERE ' + sel, null);\n"
        "    }\n"
        "}"
    ),
    objectives=[
        "Identify the two security flaws in CustomerProvider (lack of permissions and SQL injection).",
        "Explain how a rogue application on the same phone can query customer records.",
        "Provide remediations: restrict export, add read/write permissions, and use parameterized queries."
    ],
    hints=[
        "Check android:exported and the absence of android:readPermission.",
        "Look at `db.rawQuery('SELECT * FROM customers WHERE ' + sel, null);`."
    ],
    solution_criteria={
        "flaw_keyword": "provider",
        "sqli_keyword": "injection",
        "permission_fix": "permission"
    }
))


# 7. Insecure WebView Lab
_register_lab(LabExercise(
    lab_id="sim_webview_js_enabled",
    title="Lab 7: WebView with Exposed JavaScript Interface",
    difficulty="Advanced",
    scenario=(
        "A banking portal embeds a WebView to show promo announcements and account dashboards. "
        "Review the JavaScript interface and URL handling."
    ),
    inert_fixture_manifest=(
        f"<!-- {SIMULATION_NOTICE} -->\n"
        "<manifest xmlns:android='http://schemas.android.com/apk/res/android' package='com.finance.portal'>\n"
        "    <uses-permission android:name='android.permission.INTERNET'/>\n"
        "    <application android:label='FinancePortal' android:debuggable='false'>\n"
        "        <activity android:name='.WebPortalActivity' android:exported='true'/>\n"
        "    </application>\n"
        "</manifest>"
    ),
    inert_fixture_code=(
        f"// {SIMULATION_NOTICE}\n"
        "package com.finance.portal;\n"
        "public class WebPortalActivity extends Activity {\n"
        "    private WebView webView;\n"
        "    @Override protected void onCreate(Bundle savedInstanceState) {\n"
        "        super.onCreate(savedInstanceState);\n"
        "        webView = new WebView(this);\n"
        "        WebSettings settings = webView.getSettings();\n"
        "        settings.setJavaScriptEnabled(true);\n"
        "        settings.setAllowFileAccess(true);\n"
        "        webView.addJavascriptInterface(new Object() {\n"
        "            @JavascriptInterface\n"
        "            public String getAccountToken() { return AccountManager.getLiveToken(); }\n"
        "        }, 'NativeBridge');\n"
        "        // Insecure dynamic load without domain whitelisting\n"
        "        String targetUrl = getIntent().getStringExtra('target_url');\n"
        "        webView.loadUrl(targetUrl != null ? targetUrl : 'https://finance-safe.com');\n"
        "    }\n"
        "}"
    ),
    objectives=[
        "Identify the risks of addJavascriptInterface exposing getAccountToken().",
        "Identify the open redirect / arbitrary URL loading flaw via getIntent().getStringExtra('target_url').",
        "Explain how an attacker can craft an Intent to load an attacker website and exfiltrate the token."
    ],
    hints=[
        "Look at addJavascriptInterface and what method is exposed.",
        "Check how targetUrl is taken directly from an external Intent extra."
    ],
    solution_criteria={
        "interface_flaw": "javascriptinterface",
        "url_flaw": "target_url",
        "remediation": "whitelist"
    }
))


def get_all_labs() -> List[LabExercise]:
    """Return all 7 simulated lab exercises."""
    return list(LAB_REGISTRY.values())


def get_lab(lab_id: str) -> Optional[LabExercise]:
    """Return a specific lab exercise by ID."""
    return LAB_REGISTRY.get(lab_id)


# Authored relation checks supplement terminology; uncertainty never grants mastery.
_RELATIONS = {
    "sim_debuggable_leak": {"flaw_keyword": r"active|enabled|true", "attribute_fix": r"required|set|disable|false", "impact_keyword": r"attach|dump|read|inspect"},
    "sim_exported_receiver": {"flaw_keyword": r"true|unprotected|unauthorized|external", "remediation_keyword": r"require|protect|restrict|enforce|add", "component": r"broadcast|exported|trigger|unprotected"},
    "sim_cleartext_traffic": {"flaw_keyword": r"true|enabled|allows|cleartext", "protocol": r"cleartext|plaintext|unencrypted|intercept", "fix_keyword": r"use|require|replace|switch|enforce"},
    "sim_insecure_backup": {"flaw_keyword": r"true|enabled|allows", "tool_keyword": r"backup|extract|copy|read", "remediation_keyword": r"set|disable|backup"},
    "sim_hardcoded_secrets": {"flaw_keyword": r"embedded|exposed|hardcoded|client", "key_found": r"key|secret|embedded|exposed", "architecture_fix": r"store|move|server|keep"},
    "sim_insecure_provider": {"flaw_keyword": r"exported|unprotected|external", "sqli_keyword": r"sql|query|input|parameter", "permission_fix": r"require|protect|restrict|add|enforce"},
    "sim_webview_js_enabled": {"interface_flaw": r"expose|bridge|untrusted|method", "url_flaw": r"untrusted|intent|input|external|validation", "remediation": r"restrict|validate|origin|scheme|host|use"},
}

def evaluate_submission(submission: LabSubmission) -> LabResult:
    """Evaluate a learner's answers against lab solution criteria."""
    lab = get_lab(submission.lab_id)
    if not lab:
        return LabResult(
            lab_id=submission.lab_id,
            passed=False,
            score=0,
            max_score=100,
            feedback=f"Unknown lab identifier: {submission.lab_id}",
            recommendations=["Verify lab ID and retry."]
        )

    # Combine answers and findings into a searchable text block
    submitted_text = " ".join(submission.answers.values()) + " " + " ".join(submission.findings_reported)
    submitted_lower = submitted_text.lower()

    detected_flaws: List[str] = []
    criteria = lab.solution_criteria
    matched = 0
    contradictory = False
    clauses = [c.strip() for c in re.split(r"[.!?;\n]", submitted_lower.replace('"', "'")) if c.strip()]
    predicate = re.compile(r"\b(is|are|has|have|allows?|enables?|can|should|must|required|requires?|set|use|switch|remove|restrict|protect|disable|store|move|enforce|attach|exposes?|receives?|triggers?)\b")
    for key, expected in criteria.items():
        term = re.escape(str(expected).lower().replace('"', "'"))
        hits = [c for c in clauses if re.search(r"(?<!\w)" + term + r"(?!\w)", c)]
        denied = any(re.search(r"\b(no|not|never|cannot|can't|isn't|doesn't)\b.{0,48}" + term, c)
                     or re.search(term + r".{0,48}\b(is not|isn't|does not|no risk|not a problem|safe|cannot)\b", c) for c in hits)
        denied |= any(re.search(r"\b(maybe|guess|probably|unsure|not sure|might)\b", c) for c in hits)
        if any(word in key for word in ("fix", "remediation")):
            denied |= any(re.search(term + r".{0,32}\b(wrong|bad|avoid|reject)\b", c) for c in hits)
            setting = re.search(r"([\w:]+)='(true|false)'", str(expected).lower())
            if setting:
                other = "true" if setting[2] == "false" else "false"
                denied |= bool(re.search(r"\b(set|keep|leave|enable|use)\b.{0,24}" + re.escape(setting[1]) + r"\s*=\s*'" + other + "'", submitted_lower))
        # An ambiguous or contradictory claim needs review, never automatic mastery.
        relation = _RELATIONS.get(lab.lab_id, {}).get(key)
        supported = bool(relation) and any(len(c.split()) >= 3 and predicate.search(c) and re.search(relation, c) for c in hits) and not denied
        contradictory |= denied
        if supported:
            matched += 1
            detected_flaws.append(f"Rubric evidence supplied for [{key}]")
        else:
            detected_flaws.append(f"Needs specific, non-contradictory evidence for [{key}]")
    max_pts = 100
    points = round(100 * matched / max(len(criteria), 1))
    passed = bool(criteria) and matched == len(criteria) and not contradictory

    feedback = (
        f"Lab '{lab.title}' evaluation: Score {points}/{max_pts}. "
        + ("Exercise passed successfully under this deterministic simulation rubric; this is not a mastery certification." if passed else "Exercise incomplete. Review the hints and objectives to identify all flaws.")
    )

    recs = []
    if not passed:
        recs.extend(lab.hints)
    else:
        recs.append("Great job! Proceed to the next lab or review the corresponding Academy curriculum module.")

    return LabResult(
        lab_id=lab.lab_id,
        passed=passed,
        score=points,
        max_score=max_pts,
        feedback=feedback,
        detected_flaws=detected_flaws,
        recommendations=recs
    )
