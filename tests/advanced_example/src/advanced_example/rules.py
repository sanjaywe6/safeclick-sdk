"""Finding rules. The outdated-software rule reads SafeClick's known-flaws data through its context."""

from safeclick_sdk import FindingRule
from safeclick_sdk.findings import dedupe_key, finding


def _data(evidence, key):
    return next((o.data for o in evidence if o.key == key), None)


class OutdatedSoftwareRule(FindingRule):
    def evaluate(self, evidence, context):
        found = []
        for item in (_data(evidence, "page:technologies") or {}).get("items", []):
            lookup = context.reference.lookup(item["product"], item["version"])
            if lookup.status != "affected":  # "not_assessed" is not "no flaws": the page view says which it was
                continue
            worst = lookup.flaws[0]
            fix = f" Update to {worst.fixed_version} or later." if worst.fixed_version else ""
            found.append(finding(
                f"{item['product']} {item['version']} has known flaws",
                f"The page says it uses {item['product']} {item['version']}, which has {len(lookup.flaws)} known flaw(s), such as "
                f"{worst.link_id}.{fix}",
                severity=worst.severity, category="SOFTWARE_VULNERABILITY", dedupe_key=dedupe_key(item["product"]),
                evidence="page:technologies"))
        return found


class SuspiciousPageRule(FindingRule):
    def evaluate(self, evidence, context):
        page = _data(evidence, "page:summary")
        if not page or page["outcome"] != "page":
            return []
        found = []
        if page["hidden_frames"]:
            found.append(finding("The page has a hidden frame from another site",
                                 "A hidden frame from another site can be a sign of injected code. Check that you added it.",
                                 severity="MEDIUM", category="EXPOSURE", dedupe_key="hidden-frame", evidence="page:summary"))
        if page["sensitive_form_hosts"]:
            found.append(finding("A form sends passwords or card details to another site",
                                 "Check that you chose this service: " + ", ".join(page["sensitive_form_hosts"]),
                                 severity="HIGH", category="EXPOSURE", dedupe_key="off-site-form", evidence="page:summary"))
        return found


class ExposedFileRule(FindingRule):
    def evaluate(self, evidence, context):
        return [
            finding(f"A private file or folder is public: {o.data['item'].replace('_', ' ')}",
                    "Anyone can open it. Remove it from the website or block access to it, and change any password it holds.",
                    severity="HIGH", category="EXPOSURE", dedupe_key=dedupe_key(o.data["item"]), evidence=o.key)
            for o in evidence if o.key.startswith("exposed:") and o.data["exposed"]
        ]


class DmarcRule(FindingRule):
    def evaluate(self, evidence, context):
        data = _data(evidence, "email:dmarc")
        if data is None or data["policy"] in ("reject", "quarantine"):
            return []
        title = "The domain's DMARC policy doesn't stop fake email" if data["present"] else "The domain has no DMARC record"
        return [finding(title, "Others can send email that looks like it comes from this domain. Publish a DMARC record with "
                               "p=quarantine or p=reject once your own email passes.",
                        severity="MEDIUM", category="DNS", dedupe_key="dmarc", evidence="email:dmarc")]
