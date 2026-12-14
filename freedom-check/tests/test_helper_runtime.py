import json
import os
import resource
import unittest
from unittest import mock
from helper.freedom_check_helper import (HelperError, handle_request, parse_request, PROTOCOL, VERSION, read_request, apply_child_limits, CHILD_LIMITS, MAX_REQUEST)
from freedom_check.helper_protocol import validate_response

RID="7f13c9d0-4c83-4b61-a2c2-123456789abc"
AID="18304f44-1b70-4101-89e2-6b06115b7da3"
def req(op):
 return json.dumps({"protocol":PROTOCOL,"version":VERSION,"request_id":RID,"audit_id":AID,"operation":op})
def svc():
 return b"LoadState=loaded\nActiveState=inactive\nSubState=dead\nUnitFileState=disabled\n"

class HelperRuntimeTests(unittest.TestCase):

 def test_read_request_rejects_stalled_stdin(self):
  with mock.patch("helper.freedom_check_helper.select.select", return_value=([], [], [])):
   with self.assertRaisesRegex(HelperError, "input timeout"):
    read_request(fd=0, timeout=0.01)

 def test_read_request_rejects_oversized_input(self):
  rfd, wfd = os.pipe()
  try:
   os.write(wfd, b"x" * (MAX_REQUEST + 1))
   os.close(wfd); wfd = -1
   with self.assertRaisesRegex(HelperError, "too large"):
    read_request(fd=rfd, timeout=1)
  finally:
   os.close(rfd)
   if wfd >= 0: os.close(wfd)

 def test_child_resource_limits_are_applied(self):
  with mock.patch("helper.freedom_check_helper.resource.setrlimit") as set_limit:
   apply_child_limits()
  self.assertEqual(set_limit.call_count, len(CHILD_LIMITS))
  self.assertEqual(CHILD_LIMITS[resource.RLIMIT_CPU], (4, 5))
  self.assertEqual(CHILD_LIMITS[resource.RLIMIT_NOFILE], (32, 32))
  self.assertEqual(CHILD_LIMITS[resource.RLIMIT_FSIZE], (0, 0))

 def test_helper_bootstrap_uses_isolated_python_and_safe_stdlib_path(self):
  from pathlib import Path
  source = Path("helper/freedom_check_helper.py").read_text()
  self.assertTrue(source.startswith("#!/usr/bin/python3 -I"))
  self.assertLess(source.index("sys.path[:] ="), source.index("import json,"))
  self.assertIn("/usr/lib64/python3.9/lib-dynload", source)

 def test_rejects_unknown_operation(self):
  with self.assertRaises(HelperError): parse_request(req("system.run_command"))
 def test_rejects_extra_fields(self):
  x=json.loads(req("system.firewall_state")); x["path"]="/etc/shadow"
  with self.assertRaises(HelperError): parse_request(json.dumps(x))
 def test_rejects_duplicate_json_keys(self):
  with self.assertRaises(HelperError): parse_request('{"protocol":"a","protocol":"b"}')
 def test_firewall_has_distinct_sources(self):
  def run(k):
   if k=="nft": return b'{"nftables":[{"table":{"family":"inet","name":"filter"}},{"chain":{"family":"inet","table":"filter","name":"input","hook":"input","policy":"drop"}}]}'
   return svc()
  x=json.loads(handle_request(req("system.firewall_state"),run))
  self.assertEqual(x["status"],"ok")
  self.assertEqual({e["source"] for e in x["evidence"]},{"firewall-state","firewall-service-state"})
 def test_firewall_permission_failure_is_unknown_evidence(self):
  x=json.loads(handle_request(req("system.firewall_state"),lambda _k: (_ for _ in ()).throw(PermissionError())))
  self.assertEqual(x["status"],"unavailable")
  self.assertTrue(all(e["status"]=="unavailable" for e in x["evidence"]))
 def test_ssh_does_not_collect_config_contents(self):
  def run(k): return svc() if k=="ssh_service" else b"sshd.service disabled\n"
  x=json.loads(handle_request(req("system.ssh_inventory"),run))
  data=x["evidence"][0]["data"]
  self.assertFalse(data["config_contents_collected"])
  self.assertNotIn("contents",data)
  self.assertEqual(data["ssh_unit_inventory"]["units"][0]["unit"],"sshd.service")
 def test_kernel_partial_values(self):
  def read(p): return b"2\n" if p.endswith("randomize_va_space") else (_ for _ in ()).throw(PermissionError())
  x=json.loads(handle_request(req("system.kernel_security"),lambda _k:b"",read))
  self.assertEqual(x["status"],"partial")
  self.assertEqual(x["evidence"][0]["data"],{"values":{"randomize_va_space":2}})
 def test_kernel_no_values_unavailable(self):
  def read(_p): raise PermissionError()
  x=json.loads(handle_request(req("system.kernel_security"),lambda _k:b"",read))
  self.assertEqual(x["status"],"unavailable")
  self.assertEqual(x["evidence"][0]["data"],{})
 def test_socket_evidence_is_minimized(self):
  raw=b'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=123,fd=3))\nudp UNCONN 0 0 127.0.0.1:53 0.0.0.0:*'
  x=json.loads(handle_request(req("system.socket_process_metadata"),lambda _k:raw))
  data=x["evidence"][0]["data"]
  self.assertEqual(data["items"][0]["process"],"sshd")
  self.assertNotIn("pid",json.dumps(data).lower())
  self.assertNotIn("0.0.0.0",json.dumps(data))
 def test_missing_process_is_not_failure(self):
  raw=b'tcp LISTEN 0 128 127.0.0.1:8080 0.0.0.0:*'
  x=json.loads(handle_request(req("system.socket_process_metadata"),lambda _k:raw))
  self.assertEqual(x["status"],"partial")
  self.assertEqual(x["evidence"][0]["status"],"partial")
  self.assertEqual(x["evidence"][0]["data"]["missing_processes"],1)
  self.assertIn("PROCESS_METADATA_UNAVAILABLE",x["warnings"])
 def test_response_binds_request_ids(self):
  x=json.loads(handle_request(req("system.kernel_security"),lambda _k:b"",lambda _p:b"1"))
  self.assertEqual((x["request_id"],x["audit_id"],x["version"]),(RID,AID,"1.1"))
 def test_all_operation_responses_pass_application_protocol_validator(self):
  fixtures={
   "system.firewall_state": lambda k: b'{"nftables":[]}' if k=="nft" else svc(),
   "system.ssh_inventory": lambda k: svc() if k=="ssh_service" else b"sshd.service disabled\n",
   "system.kernel_security": lambda _k: b"",
   "system.socket_process_metadata": lambda _k: b'tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:* users:(("sshd",pid=7,fd=3))\n',
  }
  for operation, runner in fixtures.items():
   with self.subTest(operation=operation):
    raw=req(operation)
    expected=parse_request(raw)
    validate_response(handle_request(raw,runner,lambda _p:b"1"),expected)

 def test_ssh_truncated_inventory_is_partial_evidence(self):
  def run(k): return svc() if k=="ssh_service" else (b"other.service disabled\n" * 513)
  raw=req("system.ssh_inventory")
  expected=parse_request(raw)
  response=handle_request(raw,run)
  validated=validate_response(response,expected)
  self.assertEqual(validated["status"],"partial")
  self.assertEqual(validated["evidence"][0]["status"],"partial")
  self.assertEqual(validated["evidence"][0]["data"]["ssh_unit_inventory_status"],"DATA_PARSE_ERROR")

 def test_validator_rejects_available_ssh_with_parse_error(self):
  def run(k): return svc() if k=="ssh_service" else (b"other.service disabled\n" * 513)
  raw=req("system.ssh_inventory")
  response=json.loads(handle_request(raw,run))
  response["status"]="ok"
  response["evidence"][0]["status"]="available"
  with self.assertRaises(ValueError): validate_response(json.dumps(response),parse_request(raw))

 def test_missing_socket_process_metadata_is_partial_evidence(self):
  raw=req("system.socket_process_metadata")
  expected=parse_request(raw)
  response=handle_request(raw,lambda _k:b"tcp LISTEN 0 128 127.0.0.1:8080 0.0.0.0:*")
  validated=validate_response(response,expected)
  self.assertEqual(validated["status"],"partial")
  self.assertEqual(validated["evidence"][0]["status"],"partial")
  self.assertEqual(validated["evidence"][0]["data"]["missing_processes"],1)

 def test_validator_rejects_available_socket_evidence_with_missing_process(self):
  raw=req("system.socket_process_metadata")
  response=json.loads(handle_request(raw,lambda _k:b"tcp LISTEN 0 128 127.0.0.1:8080 0.0.0.0:*"))
  response["status"]="ok"
  response["evidence"][0]["status"]="available"
  with self.assertRaises(ValueError): validate_response(json.dumps(response),parse_request(raw))

if __name__=="__main__": unittest.main()
