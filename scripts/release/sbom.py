"""Generate SPDX 2.3 documents from the build information in shipped binaries."""

import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory


def document(archive, digest, version, binary, created):
    with TemporaryDirectory() as tmp:
        executable = Path(tmp, "sshc")
        executable.write_bytes(binary)
        info = json.loads(subprocess.check_output(["go", "version", "-m", "-json", executable]))

    def package(identifier, name, package_version):
        return {"SPDXID": identifier, "name": name, "versionInfo": package_version,
                "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
                "copyrightText": "NOASSERTION"}

    root = package("SPDXRef-Archive", archive, version)
    root["checksums"] = [{"algorithm": "SHA256", "checksumValue": digest}]
    packages = [root]
    relationships = []
    modules = set()
    for module in info.get("Deps") or []:
        actual = module.get("Replace") or module
        if not actual.get("Version") or actual["Version"] == "(devel)":
            raise ValueError(f"{archive}: missing version for {module['Path']}")
        modules.add((actual["Path"], actual["Version"]))
    for index, (name, module_version) in enumerate(sorted(modules), start=1):
        identifier = f"SPDXRef-Module-{index}"
        packages.append(package(identifier, name, module_version))
        relationships.append({"spdxElementId": root["SPDXID"], "relationshipType": "DEPENDS_ON",
                              "relatedSpdxElement": identifier})
    result = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0",
              "SPDXID": "SPDXRef-DOCUMENT", "name": archive,
              "documentNamespace": f"https://github.com/bestony/sshc/spdx/{archive}/{digest}",
              "creationInfo": {"created": created, "creators": ["Tool: sshc-release"]},
              "documentDescribes": [root["SPDXID"]], "packages": packages,
              "relationships": relationships}
    return (json.dumps(result, indent=2) + "\n").encode("utf-8")


def validate(path, archive, digest):
    from spdx_tools.spdx.parser.parse_anything import parse_file
    from spdx_tools.spdx.validation.document_validator import validate_full_spdx_document

    raw = json.loads(path.read_text(encoding="utf-8"))
    errors = validate_full_spdx_document(parse_file(str(path)))
    if errors:
        raise ValueError(f"invalid SPDX in {path.name}: {errors[0].validation_message}")
    root, = [pkg for pkg in raw["packages"] if pkg["SPDXID"] in raw["documentDescribes"]]
    checksum = {"algorithm": "SHA256", "checksumValue": digest}
    if raw["spdxVersion"] != "SPDX-2.3" or root["name"] != archive or checksum not in root["checksums"]:
        raise ValueError(f"archive mismatch in {path.name}")
