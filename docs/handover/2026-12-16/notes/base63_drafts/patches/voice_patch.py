p='~/edge-wt-1131/src/store_port/persist/live_voice.rs';s=open(p).read()
def rep(a,b):
    global s
    assert s.count(a)==1,(s.count(a),a); s=s.replace(a,b)
rep('''    // The phone's node is owned in the room by RK, under RK's own `iss`.
    // (Persist reads the binding's author as the member: a binding RK signs
    // with `iss` Alice's voice reads as standing through the voice's FIRST
    // key, and the voice pass then hands the host an empty signer roster.)
    let (bind_p, bind_p_node) =
        in_room_binding(&s.rk, &s.rk.pen.iss, &s.np, &s.group, now_ms()).await;
''','''    // The phone's node is owned in the room by Alice's voice, RK signing for
    // it, as Server's node signs it.
    let (bind_p, bind_p_node) = in_room_binding(&s.rk, &s.va, &s.np, &s.group, now_ms()).await;
''')
rep('''    // RK owns the node under its own reference, as persist's second-device
    // witness does (`tests/blob_gate_private_room.rs`): the gates read the keys
    // a node holds a private room's content under from that row's author.
    let (bind, bind_node) = in_room_binding(&s.rk, &s.rk.pen.iss, np, &s.group, now_ms()).await;
''','''    // RK binds the node speaking as Alice's voice, as Server's node signs it.
    let (bind, bind_node) = in_room_binding(&s.rk, &s.va, np, &s.group, now_ms()).await;
''')
open(p,'w').write(s)
