"""Replay the hosted 402 without weakening terminal or packet admission."""
from email.utils import formatdate
import json
import os
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault('RUNNER_TEMP',tempfile.gettempdir())
import checkpoint_packets as packets
import cache_limit as policy
import test_checkpoint_packets as packet_fixtures
import test_storage_admission as admission_fixtures


HEAD = 'HTTP/2 200\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: max-age=0, private, must-revalidate\r\nDate: '
SCRIPT = '<script type="application/json" data-target="react-app.embeddedData">'
APP = '<react-app app-name="repo" data-ssr="true" initial-path="'+policy.PATH+'">'


def sample(now,limit=10,banner=10,extra=''):
    meta=''.join(f'<meta name="{k}" content="{v}">' for k,v in policy.META.items())
    data=dict(payload=dict(actionsCachesRoute=dict(usage=dict(cacheLimitGb=limit,currentCacheSizeGb=8.38),
              cachesPath=policy.PATH,cacheItems=[dict(key='cacheLimitGb:10')])))
    section='' if banner is None else ('<section id="caches-usage-banner" data-component="Banner">'
         +f'Approaching total cache storage limit (8.38 GB of {banner} GB used)</section>')
    return ((HEAD+formatdate(now,usegmt=True)+'\r\n\r\n<html><head>'+meta+'</head><body>'+APP+SCRIPT+
             json.dumps(data)+'</script>'+section+extra+'</react-app></body></html>\n').encode())


class ReadPolicy(unittest.TestCase):
    def setUp(self):
        self.now = int(time.time())
        self.raw = sample(self.now)
        self.env = {'BARE_GENERATION':'2.0.10'}

    def test_actual_route_policy_field_and_optional_banner(self):
        self.assertEqual(policy.decode_page(self.raw,self.now),10)
        self.assertEqual(policy.decode_page(sample(self.now,6,None,extra='of 30 GB used'),self.now),6)
        for old,new in [('1450926240','1'),('repo" data-ssr','user" data-ssr'),
                        (policy.PATH+'">', policy.PATH+'/foreign">'),
                        (policy.PATH+'",','/user/repo/actions/caches",'),
                        ('"cacheLimitGb": 10','"cacheLimitGb": 20, "cacheLimitGb": 10'),
                        ('"cacheLimitGb": 10','"cacheLimitGb": null'),
                        ('"cacheLimitGb": 10','"cacheLimitGb": true'),
                        ('"cacheLimitGb": 10','"cacheLimitGb": "10"'),(' of 10 GB',' of 11 GB'),
                        (SCRIPT,'<div>'+SCRIPT),(SCRIPT,'</script>'+SCRIPT),('<body>','<body><react-app></react-app>'),
                        ('</react-app>',SCRIPT+'{}</script></react-app>'),
                        ('HTTP/2 200','HTTP/2 302'),('text/html','text/plain'),('max-age=0','max-age=300'),
                        (HEAD,'HTTP/2 200\r\nDate: bogus\r\n'+HEAD[12:]),('</html>',''),
                        ('\r\n\r\n','\r\nAge: 62\r\n\r\n')]:
            raw=self.raw.replace(old.encode(),new.encode(),1)
            self.assertNotEqual(raw,self.raw,old)
            with self.subTest(field=old,new=new),self.assertRaises((ValueError,KeyError)):
                policy.decode_page(raw,self.now)
        with self.assertRaises(ValueError): policy.decode_page(self.raw,self.now+120)

    def test_only_the_typed_denied_setting_can_select_the_bound_public_view(self):
        get=Mock(side_effect=policy.bridge.ScopedHTTPError(402))
        with patch.object(policy,'read_page',return_value=10) as source:
            cutoff=time.time()+6
            self.assertEqual(policy.service_limit(get,self.env,deadline=cutoff),10)
            source.assert_called_once_with(cutoff)
            source.reset_mock()
            with self.assertRaises(policy.bridge.ScopedHTTPError): policy.service_limit(get,{},deadline=cutoff)
            for err in [policy.bridge.ScopedHTTPError(status) for status in (401,403,404,429,500)]+[ValueError('402')]:
                with self.subTest(error=str(err)),self.assertRaises(type(err)):
                    policy.service_limit(Mock(side_effect=err),self.env)
            for invalid in (0,False,'10',11):
                with self.assertRaises(ValueError):
                    policy.service_limit(lambda p:dict(max_cache_size_gb=invalid),self.env)
            self.assertEqual(policy.service_limit(lambda p:dict(max_cache_size_gb=6),self.env),6)
            source.assert_not_called()
            source.return_value=12
            with self.assertRaisesRegex(ValueError,'paid capacity'):
                policy.service_limit(get,self.env)

    def test_replay_lease_terminal_sender_and_cache_ceiling_controls(self):
        actual=packet_fixtures.Capacity()
        actual.setUp()
        self.addCleanup(actual.tearDown)
        provider=admission_fixtures.Provider()
        provider.runs=[{'id':123,'status':'in_progress'}]
        provider.cache=actual.rows
        provider.usage=actual.storage
        def paid_endpoint(base):
            def get(path):
                if path.endswith('/actions/cache/storage-limit'):
                    raise policy.bridge.ScopedHTTPError(402)
                return base(path)
            return get
        with patch.dict(os.environ,self.env), patch.object(policy,'read_page',side_effect=lambda d:policy.decode_page(self.raw,self.now)), \
             patch.object(packets,'get_before',return_value=paid_endpoint(actual.get)):
            self.assertGreater(actual.admit(),0)
            for size in (packets.PACKET_BYTES+2*packets.MIB,451*packets.MIB):
                self.assertEqual(packets.storage.cache_fallback(paid_endpoint(provider.get),os.environ,size),
                                 actual.storage+size+2*packets.MIB+packets.storage.CACHE_FLOOR)
            provider.usage=10*1024**3
            actual.usage=(provider.usage,1)
            with self.assertRaises(packets.storage.StorageFull):
                packets.storage.cache_fallback(paid_endpoint(provider.get),os.environ,1)
            with self.assertRaises(packets.storage.StorageFull): actual.admit()


if __name__=='__main__':
    unittest.main()
