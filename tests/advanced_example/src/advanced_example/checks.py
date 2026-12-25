"""Three checks: the home page's facts, SafeClick's exposed-file list, and the domain's email policies."""

from safeclick_sdk import EXPOSURE_ITEMS, Check, Observation, Record, dns_query, exposure_check, page_facts
from safeclick_sdk.helpers.mail import find_dmarc, find_spf

# One run stores ONE record per kind and asset, so each question has a kind of its own.
EMAIL_QUESTIONS = {None: "email_spf", "_dmarc": "email_dmarc", "_mta-sts": "email_mta_sts", "_smtp._tls": "email_tls_rpt"}


class PageCheck(Check):
    def plan(self, target, context):
        return [page_facts(target.identifier)]

    def parse(self, request, validated_result, context):
        page = validated_result
        if page["outcome"] != "page":
            return [Observation("page:summary", {"outcome": page["outcome"], "status": page["status"]}, confidence="low")]
        off_site = sorted({s["host"] for s in page["scripts"] if s["off_site"]})[:20]
        unprotected = sorted({s["host"] for s in page["scripts"] if s["off_site"] and not s["integrity"]})[:20]
        technologies = [{"product": t["product"], "version": t.get("version", "")} for t in page["technologies"]]
        forms = [f["target_host"] for f in page["forms"] if f["target"] == "off_site" and (f["password_fields"] or f["card_fields"])]
        summary = {
            "outcome": "page", "status": page["status"], "complete": page["complete"], "script_hosts": off_site,
            "unprotected_script_hosts": unprotected, "hidden_frames": sum(1 for f in page["frames"] if f["hidden"] and f["off_site"]),
            "hidden_links": page["hidden_links"]["off_site"], "mixed_content": page["mixed_content"],
            "patterns": sum(page["script_patterns"].values()), "sensitive_form_hosts": sorted(set(forms))[:10],
        }
        return [
            Observation("page:summary", summary),
            Observation("page:technologies", {"items": technologies}),
            Record("page", {"summary": {k: v for k, v in summary.items() if k != "outcome"}, "technologies": technologies,
                            "headers": sorted(page["security_headers"])}),
        ]


class ExposureCheck(Check):
    def plan(self, target, context):
        return [exposure_check(target.identifier, item) for item in EXPOSURE_ITEMS]

    def parse(self, request, validated_result, context):
        item = request.params["item"]
        data = {"item": item, "status": validated_result["status"], "exposed": validated_result["exposed"]}
        return [Observation(f"exposed:{item}", data), Record(f"exposed_{item}", data)]


class EmailCheck(Check):
    def plan(self, target, context):
        return [dns_query(target.identifier, "TXT", name_prefix=prefix) for prefix in EMAIL_QUESTIONS]

    def parse(self, request, validated_result, context):
        prefix = request.params.get("name_prefix")
        kind, texts = EMAIL_QUESTIONS[prefix], validated_result["records"]
        policy = ""
        if prefix is None:
            found = find_spf(texts)
            present = found.record is not None
        elif prefix == "_dmarc":
            found = find_dmarc(texts)
            present, policy = found.record is not None, (found.record.policy or "") if found.record else ""
        else:
            present = any(text.startswith(("v=STSv1", "v=TLSRPTv1")) for text in texts)
        data = {"name": validated_result["name"], "present": present, "policy": policy}
        return [Observation(kind.replace("_", ":", 1), data), Record(kind, data)]
