from contextlib import closing
from pathlib import Path
import fcntl,hashlib,hmac,json,os,sys,tempfile,threading,time
from urllib.parse import urlencode
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ai import chat_people as cp
from tools.telegram_command_webapp import Server
from playwright.sync_api import sync_playwright
with tempfile.TemporaryDirectory() as tmp:
 root=Path(tmp)/'people'
 with closing(cp.connect(root)) as db,db:
  cp.ingest(db,[dict(platform=p,account='fixture',external=str(i),label=label,coverage='partial',messages=[dict(id='1',at='2026-11-05T12:00:00.000+00:00',sender='Fixture',text='Messaggio sintetico di collaudo <script>bad()</script>',kind='text',media=[])]) for i,(p,label) in enumerate([('whatsapp','Demo User'),('telegram','Demo'),('profile_chat','demo_handle')])])
 overview,handle=cp.overview,cp.handle
 cp.overview=lambda:overview(root)
 cp.handle=lambda payload,actor:handle(payload,actor,root)
 token='{}:synthetic-fixture-only'.format(123)
 owner=123456
 values={'auth_date':str(int(time.time())),'user':json.dumps({'id':owner,'first_name':'Fixture'})}
 check='\n'.join(f'{k}={values[k]}' for k in sorted(values))
 secret=hmac.new(b'WebAppData',token.encode(),hashlib.sha256).digest()
 values['hash']=hmac.new(secret,check.encode(),hashlib.sha256).hexdigest()
 server=Server(('127.0.0.1',0),db_path=Path(tmp)/'unused',bot_token=token,allowed_user_id=owner,public_origin='http://127.0.0.1')
 port=server.server_address[1];server.public_origin=f'http://127.0.0.1:{port}'
 thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
 with sync_playwright() as p:
  browser=p.chromium.launch(headless=True,channel=os.getenv('PLAYWRIGHT_CHANNEL'))
  context=browser.new_context(viewport={'width':390,'height':844})
  # Only the loopback server and the in-memory Telegram stub are part of this test.
  context.route('**/*',lambda route:route.abort())
  context.route(server.public_origin+'/**',lambda route:route.continue_())
  context.route('https://telegram.org/js/**',lambda route:route.fulfill(content_type='text/javascript',body='window.Telegram={WebApp:{initData:'+json.dumps(urlencode(values))+',ready(){},expand(){}}};'))
  page=context.new_page();errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
  page.goto(server.public_origin+'/people.html')
  page.get_by_text('Seleziona le chat e scegli a chi appartengono.',exact=True).wait_for()
  page.locator('#chats input').check() if page.locator('#chats input').count()==1 else None
  for box in page.locator('#chats input').all():box.check()
  page.locator('#name').fill('Demo')
  page.locator('#assign').click()
  assert page.locator('#confirm').is_visible()
  assert page.locator('#preview-chats p').count()==3
  assert overview(root)['people']==[]
  page.locator('#save').click()
  page.get_by_text('Associazioni salvate.',exact=True).wait_for()
  assert len(overview(root)['people'])==1
  assert page.locator('#history article').count()==3
  assert page.locator('#history script').count()==0
  page.locator('#unlinked').uncheck()
  page.locator('#search').fill('demo_handle')
  assert page.locator('#chats input').count()==1
  page.locator('#chats input').check();page.locator('#detach').click();page.locator('#save').click()
  page.get_by_text('Associazioni salvate.',exact=True).wait_for()
  page.wait_for_function("document.querySelectorAll('#history article').length===2")
  assert sum(c['person_id'] is None for c in overview(root)['chats'])==1
  page.locator('#search').fill('')
  page.screenshot(path='/tmp/chat-people-mobile-qa.png',full_page=True)
  assert page.evaluate('document.documentElement.scrollWidth<=window.innerWidth')
  assert not errors,errors
  # Identity is mandatory even for overview; wrong origin blocks mutations.
  assert context.request.get(server.public_origin+'/api/people').status==401
  response=context.request.post(server.public_origin+'/api/people',headers={'Authorization':'tma '+urlencode(values),'Origin':'https://wrong.example'},data={'action':'assign'})
  assert response.status==403
  print('PASS: mobile multi-select, preview-before-save, three-platform timeline, literal text, detach, layout, auth and origin gate')
  browser.close()
 server.shutdown();server.server_close();thread.join()
