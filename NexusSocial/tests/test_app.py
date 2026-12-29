from contextlib import closing
import secrets
import jwt
import http.cookiejar
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading

ROOT = Path(__file__).resolve().parents[1]

class Client:
    def __init__(self, base):
        self.base=base
        self.opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def call(self, path, payload=None):
        req=urllib.request.Request(self.base+"/api/"+path)
        if payload is not None:
            req=urllib.request.Request(req.full_url,data=json.dumps(payload).encode(),
                headers={"Content-Type":"application/json","X-Nexus-Request":"1"})
        try:
            with self.opener.open(req,timeout=5) as r:
                return r.status,json.loads(r.read())
        except urllib.error.HTTPError as err:
            return err.code,json.loads(err.read())

def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]

class FakeVerifier(BaseHTTPRequestHandler):
    result="allowed"
    identity_id=None
    subject=None
    last_payload=None
    secret=None
    application_id=None
    def do_POST(self):
        self.__class__.last_payload=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        payload=self.__class__.last_payload
        result={'decision':self.__class__.result,'subject_id':payload.get('subject_id',self.subject),'external_session':payload['external_session'],
          'flow_id':payload.get('flow_id','test-flow'),'holder_token':secrets.token_urlsafe(48),'message':'Verification required',
          'iss':'verityid','aud':self.application_id,'iat':int(time.time()),'exp':int(time.time())+60,
          'jti':secrets.token_hex(16),'request_nonce':self.headers.get('X-Verity-Nonce')}
        if self.result == "ALLOW" or self.path.endswith('/profile'):
            result["identity_id"] = self.identity_id
            result["profile"] = {"full_name": "Fictional","email": "apiuser@example.test"}
        raw=json.dumps({'signed_response':jwt.encode(result,self.secret,algorithm='HS256')}).encode()
        self.send_response(200);self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
    def log_message(self,*args): pass

class NexusTests(unittest.TestCase):
    def launch(self, mode="demo", url=""):
        self.temp=tempfile.TemporaryDirectory()
        self.db=Path(self.temp.name)/"test.sqlite3"
        self.base="http://127.0.0.1:"+str(port())
        env={**os.environ,"NEXUS_PORT":self.base.rsplit(":",1)[1],"NEXUS_HOST":"127.0.0.1",
             "NEXUS_DB":str(self.db),"VERITYID_MODE":mode,"VERITYID_URL":url,"NEXUS_SECURE_COOKIE":"0"}
        if mode=='api':
            config=Path(self.temp.name)/'integration.json'
            FakeVerifier.secret=secrets.token_urlsafe(48);FakeVerifier.application_id=secrets.token_hex(16)
            config.write_text(json.dumps({'secret':FakeVerifier.secret,'application_id':FakeVerifier.application_id,
                'api_origin':url.rsplit('/',1)[0],'holder_origin':'http://127.0.0.1:5173'}))
            env['NEXUS_INTEGRATION_CONFIG']=str(config)
        self.proc=subprocess.Popen([sys.executable,str(ROOT/"server.py")],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(self.stop)
        for _ in range(80):
            try:
                urllib.request.urlopen(self.base+"/api/config",timeout=.2).close()
                return
            except OSError:
                if self.proc.poll() is not None: self.fail("Server exited")
                time.sleep(.05)
        self.fail("Server did not start")
    def stop(self):
        if self.proc.poll() is None:
            if os.name=='nt': subprocess.run(['taskkill','/pid',str(self.proc.pid),'/t','/f'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            else: self.proc.terminate()
            self.proc.wait(timeout=5)
    def register(self, client, name, scenario="allowed"):
        return client.call("register",{"username":name,"display_name":name,"email":name+"@example.test","password":"test-password-123","scenario":scenario})
    def login(self,client,name,scenario="allowed"):
        return client.call("login",{"login":name,"password":"test-password-123","scenario":scenario})

    def test_demo_workflow_and_access_control(self):
        self.launch()
        a,b=Client(self.base),Client(self.base)
        self.assertEqual(a.call("feed")[0],401)
        status,response=self.register(a,"testuser")
        self.assertEqual(status,201);self.assertEqual(response["user"]["status"],"valid")
        self.assertEqual(self.register(b,"otheruser")[0],201)
        status,post=a.call("posts",{"body":"Hello Nexus!"})
        self.assertEqual(status,201);pid=post["id"]
        self.assertEqual(b.call(f"posts/{pid}/like",{})[0],200)
        self.assertEqual(b.call(f"posts/{pid}/comment",{"body":"Welcome!"})[0],200)
        feed=a.call("feed")[1]["posts"]
        self.assertEqual(feed[0]["like_count"],1);self.assertEqual(feed[0]["comments"][0]["body"],"Welcome!")
        self.assertEqual(b.call(f"posts/{pid}/delete",{})[0],403)
        self.assertEqual(a.call("checks")[1]["checks"][0]["decision"],"allowed")
        self.assertEqual(a.call(f"posts/{pid}/delete",{})[0],200)
        self.assertEqual(a.call("feed")[1]["posts"],[])
        with closing(sqlite3.connect(self.db)) as conn:
            hashed=conn.execute("SELECT password_hash FROM users WHERE username='testuser'").fetchone()[0]
            self.assertTrue(hashed.startswith("$argon2id$"))
            self.assertNotIn("test-password-123",hashed)
        # A denial invalidates even another existing session.
        second=Client(self.base)
        self.assertEqual(self.login(second,"testuser","not_allowed")[0],403)
        self.assertEqual(a.call("feed")[0],401)
        self.assertEqual(self.login(a,"testuser","allowed")[1]["code"],"blocked")
        # Pending registration can retry after simulated service failure.
        c=Client(self.base)
        self.assertEqual(self.register(c,"pendinguser","unavailable")[0],503)
        self.assertIsNone(c.call("me")[1]["user"])
        self.assertEqual(self.login(c,"pendinguser")[0],200)
        self.assertEqual(c.call("logout",{})[0],200)
        self.assertEqual(c.call("feed")[0],401)

    def launch_api(self):
        upstream=ThreadingHTTPServer(("127.0.0.1",0),FakeVerifier)
        thread=threading.Thread(target=upstream.serve_forever,daemon=True);thread.start()
        self.addCleanup(upstream.server_close);self.addCleanup(upstream.shutdown)
        FakeVerifier.result="VERIFY"
        FakeVerifier.subject=secrets.token_hex(16)
        FakeVerifier.identity_id=secrets.token_hex(16)
        self.launch("api","http://127.0.0.1:"+str(upstream.server_port)+"/verify")

    def test_existing_account_needs_ownership_and_matching_approval(self):
        from argon2 import PasswordHasher
        self.launch_api()
        a=Client(self.base)
        subject=secrets.token_hex(16)
        password=secrets.token_urlsafe(32)
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("INSERT INTO users(id,username,email,display_name,password_hash,status,created_at) VALUES(?,?,?,?,?,'pending',?)",
                (subject,"apiuser","ApiUser@example.test","Fictional",PasswordHasher().hash(password),int(time.time())))
            conn.commit()
            self.assertEqual(a.call("sso/start",{})[0],403)
            self.assertEqual(a.call("sso/profile",{"legacy_id":subject})[0],403)
            self.assertEqual(a.call("login",{"login":"apiuser","password":secrets.token_hex(32)})[0],401)
            self.assertEqual(a.call("login",{"login":"apiuser","password":password})[0],200)
            self.assertNotIn("password",FakeVerifier.last_payload)
            self.assertNotIn("nexus_password",FakeVerifier.last_payload)
            self.assertEqual(FakeVerifier.last_payload["subject_id"],subject)
            self.assertEqual(a.call("sso/complete",{})[0],202)
            FakeVerifier.result="ALLOW"
            self.assertEqual(a.call("sso/complete",{})[0],403)
            self.assertIsNone(conn.execute("SELECT verity_user_id FROM users").fetchone()[0])
            self.assertEqual(a.call("feed")[0],401)
            FakeVerifier.subject=subject
            conn.execute("UPDATE users SET status='blocked'")
            conn.commit()
            self.assertEqual(a.call("sso/complete",{})[0],403)
            self.assertEqual(conn.execute("SELECT status,verity_user_id FROM users").fetchall(),[('blocked',None)])
            self.assertEqual(a.call("feed")[0],401)

    def test_api_mode_ignores_client_scenario_and_fails_closed(self):
        self.launch_api()
        a=Client(self.base)
        self.assertEqual(self.register(a,'apiuser','allowed')[0],200)
        self.assertNotIn("password",FakeVerifier.last_payload)
        self.assertNotIn("scenario",FakeVerifier.last_payload)
        self.assertEqual(a.call("sso/complete",{})[0],202)
        self.assertEqual(a.call("feed")[0],401)
        with closing(sqlite3.connect(self.db)) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0],0)
            self.assertTrue(conn.execute("SELECT signup_hash FROM sso_requests").fetchone()[0].startswith("$argon2id$"))
        from argon2 import PasswordHasher
        linked_id = secrets.token_hex(16)
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("INSERT INTO users(id,username,email,display_name,password_hash,status,created_at,verity_user_id) VALUES(?,?,?,?,?,'valid',?,?)",
                (secrets.token_hex(16),'apiuser','apiuser@example.test','Fictional',PasswordHasher().hash('test-password-123'),int(time.time()),linked_id))
            conn.commit()
        code,result=self.login(a,"apiuser","allowed")
        self.assertEqual(code,202)
        self.assertTrue(result['verification_required'])
        self.assertIsNone(a.call("me")[1]["user"])
        self.assertNotIn("password",FakeVerifier.last_payload)
        self.assertNotIn("scenario",FakeVerifier.last_payload)
        self.assertEqual(a.call('verification/complete',{})[0],202)
        FakeVerifier.result='ALLOW'
        FakeVerifier.identity_id=None
        self.assertEqual(a.call('verification/complete',{})[0],403)
        FakeVerifier.identity_id=secrets.token_hex(16)
        self.assertEqual(a.call('verification/complete',{})[0],403)
        self.assertEqual(a.call('feed')[0],401)
        FakeVerifier.identity_id=linked_id
        self.assertEqual(a.call('verification/complete',{})[0],200)
        self.assertEqual(a.call('verification/complete',{})[0],401)
        self.assertEqual(a.call('feed')[0],200)
        FakeVerifier.result='VERIFY'
        self.assertEqual(a.call('feed')[0],503)
        self.assertTrue(a.call('me')[1]['restricted'])
        self.assertEqual(a.call('notifications')[0],200)
        self.assertEqual(a.call('posts',{'body':'Blocked session cannot post'})[0],503)

if __name__=="__main__":
    unittest.main()
