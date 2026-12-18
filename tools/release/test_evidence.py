import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

import qualify
import verify_candidate as verify

SOURCE = "a" * 64

def sha(data): return hashlib.sha256(data).hexdigest()
def write_json(path, value): path.write_text(json.dumps(value))

def sample_worker(root):
    root = Path(root); (root / "archives").mkdir(parents=True); (root / "evidence").mkdir()
    mod, sums, graph, source_sbom = b"module example", b"sum", b"graph", b"source-sbom"
    (root / "evidence/modules.txt").write_bytes(graph); (root / "evidence/source-modules.spdx.json").write_bytes(source_sbom)
    rec = {"schema":"caselantern-candidate-build/v1alpha1", "unsigned":True, "source_git_object_format":"sha256", "source_commit":SOURCE,
           "go_mod_sha256":sha(mod),"go_sum_sha256":sha(sums),"module_graph_sha256":sha(graph),"source_sbom_sha256":sha(source_sbom),"toolchain_archive_sha256":"verified", "artifacts":[]}
    for target in sorted(verify.TARGETS):
        osname, arch = target.split("/"); binary = "caselantern.exe" if osname == "windows" else "caselantern"
        content = (target + " executable").encode(); archive=f"caselantern_0.6.0_{osname}_{arch}.zip"; sbom=f"{osname}-{arch}.spdx.json"
        with zipfile.ZipFile(root / "archives" / archive, "w") as z:
            z.writestr(binary,content); z.writestr("BUILD.json",json.dumps({"source_commit":SOURCE,"target":target}));z.writestr("go.mod",mod);z.writestr("go.sum",sums)
            for fixture in qualify.FIXTURES:
                if fixture != "BUILD.json": z.writestr(fixture, (fixture + " data").encode())
        binary_sha=sha(content)
        doc={"spdxVersion":"SPDX-2.3","packages":[{"name":f"{osname}-{arch}-{binary}","versionInfo":"sha256:"+binary_sha,"checksums":[{"algorithm":"SHA256","checksumValue":binary_sha}]},{"name":"stdlib","versionInfo":"go1.27.5"},{"name":"example-module","versionInfo":"v1"}]}
        write_json(root / "evidence" / sbom,doc)
        rec["artifacts"].append({"target":target,"archive":archive,"executable":binary,"sbom":sbom,"archive_sha256":sha((root/"archives"/archive).read_bytes()),"executable_sha256":binary_sha,"sbom_sha256":sha((root/"evidence"/sbom).read_bytes())})
    write_json(root/"evidence/candidate-build.json",rec)
    return rec

class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.a=self.root/"a";self.b=self.root/"b";self.record=sample_worker(self.a);sample_worker(self.b)
    def tearDown(self): self.tmp.cleanup()
    def save(self): write_json(self.a/"evidence/candidate-build.json",self.record)
    def test_valid_and_nondeterministic_document_metadata(self):
        row=self.record["artifacts"][0]; p=self.b/"evidence"/row["sbom"]; d=json.loads(p.read_text());d["creationInfo"]={"created":"2030-01-01T00:00:00Z"};write_json(p,d)
        record=json.loads((self.b/"evidence/candidate-build.json").read_text());record["artifacts"][0]["sbom_sha256"]=sha(p.read_bytes());write_json(self.b/"evidence/candidate-build.json",record)
        verify.compare(self.a,self.b,SOURCE)
    def test_modified_archive(self):
        p=self.a/"archives"/self.record["artifacts"][0]["archive"];p.write_bytes(p.read_bytes()+b"changed")
        with self.assertRaises(ValueError): verify.verify_worker(self.a,SOURCE)
    def test_falsified_record(self):
        self.record["artifacts"][0]["executable_sha256"]="0"*64;self.save()
        with self.assertRaises(ValueError): verify.verify_worker(self.a,SOURCE)
    def test_swapped_sbom_even_with_updated_digest(self):
        x,y=self.record["artifacts"][:2];p=self.a/"evidence"/x["sbom"];p.write_bytes((self.a/"evidence"/y["sbom"]).read_bytes());x["sbom_sha256"]=sha(p.read_bytes());self.save()
        with self.assertRaises(ValueError): verify.verify_worker(self.a,SOURCE)
    def test_missing_and_duplicate_targets(self):
        for rows in (self.record["artifacts"][:-1],self.record["artifacts"][:-1]+[self.record["artifacts"][0]]):
            r=copy.deepcopy(self.record);r["artifacts"]=rows;write_json(self.a/"evidence/candidate-build.json",r)
            with self.assertRaises(ValueError): verify.verify_worker(self.a,SOURCE)
    def test_inventory_difference(self):
        row=self.record["artifacts"][0];p=self.b/"evidence"/row["sbom"];d=json.loads(p.read_text());d["packages"][-1]["versionInfo"]="v2";write_json(p,d)
        r=json.loads((self.b/"evidence/candidate-build.json").read_text());r["artifacts"][0]["sbom_sha256"]=sha(p.read_bytes());write_json(self.b/"evidence/candidate-build.json",r)
        with self.assertRaises(ValueError):verify.compare(self.a,self.b,SOURCE)
    def test_archive_build_identity(self):
        row=self.record["artifacts"][0];p=self.a/"archives"/row["archive"]
        with zipfile.ZipFile(p) as z: members={name:z.read(name) for name in z.namelist()}
        members["BUILD.json"]=json.dumps({"source_commit":"b"*64,"target":row["target"]}).encode()
        with zipfile.ZipFile(p,"w") as z:
            for name, data in members.items(): z.writestr(name,data)
        row["archive_sha256"]=sha(p.read_bytes());self.save()
        with self.assertRaises(ValueError):verify.verify_worker(self.a,SOURCE)

class QualificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.worker=self.root/"worker";self.record=sample_worker(self.worker);self.row=next(r for r in self.record["artifacts"] if r["target"]=="linux/arm64");self.archive=self.worker/"archives"/self.row["archive"];self.extracted=self.root/"extracted";self.extracted.mkdir()
        with zipfile.ZipFile(self.archive) as z:z.extractall(self.extracted)
    def tearDown(self): self.tmp.cleanup()
    def verify(self,archive=None,source=SOURCE):return qualify.verify_inputs(self.extracted,archive or self.archive,self.record,source,"linux/arm64")
    def test_valid(self):self.verify()
    def test_unrelated_zip(self):
        other=self.worker/"archives"/self.record["artifacts"][0]["archive"]
        with self.assertRaises(ValueError):self.verify(other)
    def test_substituted_executable(self):
        (self.extracted/"caselantern").write_bytes(b"substituted")
        with self.assertRaises(ValueError):self.verify()
    def test_modified_fixture(self):
        (self.extracted/qualify.FIXTURES[1]).write_bytes(b"modified")
        with self.assertRaises(ValueError):self.verify()
    def test_incorrect_source(self):
        with self.assertRaises(ValueError):self.verify(source="b"*64)
    def test_incorrect_target(self):
        with self.assertRaises(ValueError):qualify.verify_inputs(self.extracted,self.archive,self.record,SOURCE,"darwin/arm64")

if __name__ == "__main__": unittest.main()
