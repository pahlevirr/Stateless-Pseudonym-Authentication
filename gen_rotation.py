import sys
FILTER = '--filter' in sys.argv
args = [a for a in sys.argv[1:] if a != '--filter']
N=int(args[0])
HEAD="""theory StatelessPseudonymRotation
begin
builtins: diffie-hellman, symmetric-encryption
functions: mac/2, kdf/2, tn/1

restriction OnlyOnce:
  "All x #i #j. OnlyOnce(x)@i & OnlyOnce(x)@j ==> #i = #j"
@FILTERRES@
rule Setup_Server:
  [ Fr(~mk) ] --[ OnlyOnce('server'), MKCreated(~mk) ]-> [ !MK(~mk) ]

rule Register_Device:
  [ !MK(mk), Fr(~t0) ]
  --[ OnlyOnce(<'dev', $D>), Issued(~t0, $D) ]->
  [ !DevKey($D, kdf(mk, $D)), !DevTicket($D, ~t0, '0'), !Ticket(~t0, $D, '0'), Out(~t0) ]

rule Reveal_Device:
  [ !DevKey(D, kd) ] --[ RevDev(D) ]-> [ Out(kd) ]

rule Reveal_MK:
  [ !MK(mk) ] --[ OnlyOnce('revmk'), RevMK() ]-> [ Out(mk), !MKLeaked() ]

rule Forge_Ticket:
  [ !MKLeaked(), In(<t, id, g>) ] --[ Forged(t, id) ]-> [ !Ticket(t, id, g) ]
"""
SERVER="""
rule S2_Cookie_g@g@:
  [ !MK(mk), !Ticket(T, id, '@g@'), In(T) ] --[ TicketUse(T, id), CookieMade(id, T) ]-> [ Out(mac(mk, <T, 'win'>)) ]

rule S4_Accept_g@g@:
  let Ns = mac(mk, <T, 'win'>)
      kd = kdf(mk, id)
      gy = 'g'^~y
      sk = kdf(gx^~y, <Ns, nd>)
      T2 = tn(sk)
      c  = senc(T2, sk)
  in
  [ !MK(mk), !Ticket(T, id, '@g@'), In(<T, nd, gx, mac(kd, <Ns, nd, gx, T>)>), Fr(~y) ]
  --[ ServerAcc(id, sk, nd), TicketUse(T, id), Eph(~y), Issued(T2, id), TagMade(id, <Ns, nd, gy, c, T>)@FILT@ ]->
  [ @NEXTT@Out(<gy, c, mac(kd, <Ns, nd, gy, c, T>)>) ]
"""
DEV="""
rule D1_Hello_g@g@:
  [ !DevTicket(D, T, '@g@') ] --> [ Out(T) ]

rule D3_Respond_g@g@:
  let gx = 'g'^~x in
  [ !DevKey(D, kd), !DevTicket(D, T, '@g@'), In(Ns), Fr(~nd), Fr(~x) ]
  --[ DevStart(D, ~nd), Eph(~x), TagMade(D, <Ns, ~nd, gx, T>) ]->
  [ DevRun@g@(D, kd, T, Ns, ~nd, ~x),
    Out(<T, ~nd, gx, mac(kd, <Ns, ~nd, gx, T>)>) ]

rule D4_Finish_g@g@:
  let sk = kdf(gy^~x, <Ns, ~nd>)
      T2 = tn(sk)
      c  = senc(T2, sk)
  in
  [ DevRun@g@(D, kd, T, Ns, ~nd, ~x),
    In(<gy, c, mac(kd, <Ns, ~nd, gy, c, T>)>) ]
  --[ DevAcc(D, sk, ~nd), Gen('@g@', D)@ROT@ ]->
  [ @STORE@]
"""
TAIL="""
lemma mk_secret [reuse, heuristic=s]:
  "All mk #s #i. MKCreated(mk)@s & K(mk)@i ==> (Ex #r. RevMK()@r)"
lemma kd_secret [reuse, heuristic=s]:
  "All id mk #s #i. MKCreated(mk)@s & K(kdf(mk, id))@i
     ==> (Ex #r. RevMK()@r) | (Ex #r. RevDev(id)@r)"
lemma cookie_auth [reuse, heuristic=s]:
  "All mk t #s #i. MKCreated(mk)@s & K(mac(mk, <t, 'win'>))@i
     ==> (Ex #r. RevMK()@r) | (Ex id #j. CookieMade(id, t)@j & j < i)"
lemma tag_auth [reuse, heuristic=s]:
  "All mk id m #s #i. MKCreated(mk)@s & K(mac(kdf(mk, id), m))@i
     ==> (Ex #r. RevMK()@r) | (Ex #r. RevDev(id)@r) | (Ex #j. TagMade(id, m)@j & j < i)"
lemma eph_secret [reuse, heuristic=s]:
  "All e #s #i. Eph(e)@s & K(e)@i ==> F"

lemma executable [heuristic=o]:
  exists-trace
  "Ex D sk nd #i #j. ServerAcc(D, sk, nd)@i & DevAcc(D, sk, nd)@j & #i < #j
     & not (Ex #r. RevDev(D)@r) & not (Ex #r. RevMK()@r)"

lemma rotation_chain [heuristic=o]:
  exists-trace
  "Ex D #i #j #k. Gen('0', D)@i & Gen('1', D)@j & Gen('@TOP@', D)@k & #i < #j & #j < #k
     & not (Ex #r. RevDev(D)@r) & not (Ex #r. RevMK()@r)"

lemma forward_secrecy [heuristic=o]:
  "All D sk nd #i #j.
     DevAcc(D, sk, nd)@i & K(sk)@j
     ==> (Ex #r. RevDev(D)@r & r < i) | (Ex #r. RevMK()@r & r < i)"

lemma device_auth [heuristic=o]:
  "All D sk nd #i.
     DevAcc(D, sk, nd)@i
     ==> (Ex #j. ServerAcc(D, sk, nd)@j & j < i)
       | (Ex #r. RevDev(D)@r & r < i) | (Ex #r. RevMK()@r & r < i)"

lemma server_agreement [heuristic=o]:
  "All D sk nd #i.
     ServerAcc(D, sk, nd)@i
     ==> (Ex #j. DevStart(D, nd)@j & j < i)
       | (Ex #r. RevDev(D)@r & r < i) | (Ex #r. RevMK()@r & r < i)"

lemma server_injective_agreement [heuristic=o]:
  "All D sk1 sk2 nd #i #k.
     ServerAcc(D, sk1, nd)@i & ServerAcc(D, sk2, nd)@k
     ==> (#i = #k)
       | (Ex #r. RevDev(D)@r & r < i) | (Ex #r. RevDev(D)@r & r < k)
       | (Ex #r. RevMK()@r & r < i) | (Ex #r. RevMK()@r & r < k)"

lemma replay_witness [heuristic=o]:
  exists-trace
  "Ex D sk1 sk2 nd #i #k.
     ServerAcc(D, sk1, nd)@i & ServerAcc(D, sk2, nd)@k & #i < #k
     & not (sk1 = sk2)
     & not (Ex #r. RevDev(D)@r) & not (Ex #r. RevMK()@r)"
end
"""
o=HEAD
for g in range(N+1):
    nxt = "!Ticket(T2, id, '%d'), "%(g+1) if g<N else ""
    o+=SERVER.replace("@NEXTT@",nxt).replace("@g@",str(g))
for g in range(N+1):
    rot = ", Rotated(D, T, T2)" if g<N else ""
    st  = "!DevTicket(D, T2, '%d') "%(g+1) if g<N else ""
    o+=DEV.replace("@ROT@",rot).replace("@STORE@",st).replace("@g@",str(g))
o+=TAIL.replace("@TOP@",str(min(N,2)))
out = args[1] if len(args) > 1 else "stateless_pseudonym_rotation.spthy"
o = o.replace("@N@", str(N))
if FILTER:
    o = o.replace("@FILT@", ", Filtered(mac(kd, <Ns, nd, gx, T>))")
    o = o.replace("@FILTERRES@", """
restriction NoReplay:
  "All t #i #j. Filtered(t)@i & Filtered(t)@j ==> #i = #j"
""")
    i = o.index("lemma replay_witness")
    o = o[:i] + "end\n"
else:
    o = o.replace("@FILT@", "").replace("@FILTERRES@", "")
open(out, "w").write(o)
