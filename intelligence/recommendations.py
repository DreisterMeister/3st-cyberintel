
import math


def valid_score(value, minimum, maximum):

    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and minimum <= value <= maximum
    )


def generate_recommendations(cves):

    recommendations = []

    known_exploited = []
    critical = []
    high_epss = []
    missing_metrics = []

    for cve in cves:

        cve_id = cve.get("id")
        cvss = cve.get("cvss")
        epss = cve.get("epss")
        kev = cve.get("kev")

        if kev is True:
            known_exploited.append(cve_id)

        if valid_score(cvss, 0, 10):

            if cvss >= 9.0:
                critical.append(cve_id)

        if valid_score(epss, 0, 1):

            if epss >= 0.10:
                high_epss.append(cve_id)

        if (
            not valid_score(cvss, 0, 10)
            or not valid_score(epss, 0, 1)
            or type(kev) is not bool
        ):
            missing_metrics.append(cve_id)

    if known_exploited:

        recommendations.append(
            "Prioritize vulnerabilities confirmed "
            "in the CISA Known Exploited "
            "Vulnerabilities catalog. Verify "
            "affected assets and apply vendor-approved "
            "remediation as soon as practical."
        )

    if critical:

        recommendations.append(
            "Review critical vulnerabilities "
            "and identify affected systems. "
            "Prioritize remediation according to "
            "asset exposure and business impact."
        )

    if high_epss:

        recommendations.append(
            "Review vulnerabilities with elevated "
            "exploitation probability. Combine "
            "exploit likelihood with asset exposure "
            "and operational impact."
        )

    if missing_metrics:

        recommendations.append(
            "Some vulnerability metrics are "
            "unavailable. Do not interpret missing "
            "information as an absence of risk."
        )

    recommendations.extend([

        "Verify affected software versions "
        "against original vendor advisories.",

        "Maintain security updates, tested backups "
        "and appropriate monitoring.",

        "Test remediation measures before "
        "deployment where operationally possible.",

        "Review externally accessible services "
        "and enforce least privilege and "
        "network segmentation."
    ])

    return recommendations
