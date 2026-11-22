"""第 3 轮的程序体。

偏移量按十进制常量书写, 状态表以十进制偏移的十六进制字符串为键。
"""

M32 = 0xFFFFFFFF
def u32(x): return x & M32
def W(x): return x & 0xFFFF
def B0(x): return x & 0xFF
def B1(x): return (x >> 8) & 0xFF
def B2(x): return (x >> 16) & 0xFF
def HB(x): return (x >> 24) & 0xFF

def T4(ctx, off, idx):
    i = (idx & 0xFF) * 4
    return int.from_bytes(ctx[off+i:off+i+4], 'little')

def S2read(ctx, idx):
    return ctx[0x2ee0 + (idx & 0xFF)]

def S1read(ctx, idx):
    return ctx[0x5300 + (idx & 0xFF)]

def round3_sub8000(ctx, st, a2, a3, a4, a5, a6, v6, v8, v9, v10, v11, v12):
    T3950, T2ff0, T4ac0, T46a0 = 0x3950, 0x2ff0, 0x4ac0, 0x46a0
    T4ef0, T4290, T3d70, T3410 = 0x4ef0, 0x4290, 0x3d70, 0x3410
    S2_off = 0x2ee0

    v13 = T4(ctx, T3950, a2 ^ 0x66) ^ u32(v9)
    v14 = T4(ctx, T3950, u32(st[0x3c0]) ^ 0x45) ^ u32(v6)
    st[0x270] = v14
    st[0x3c0] = B0(v14)
    v15 = v14
    st[0x390] = B1(v14)
    v16 = T4(ctx, T46a0, u32(st[0x330]) ^ 0xC1) ^ v13
    v17 = (T4(ctx, T46a0, u32(st[0x3b8]) ^ 0xA0)
           ^ T4(ctx, T2ff0, B2(a6) ^ 0x39)
           ^ T4(ctx, T4ac0, HB(st[0x298]) ^ 0x5E)
           ^ u32(st[0x5a8])
           ^ T4(ctx, T3950, a4 ^ 0x93))
    v18 = (T4(ctx, T2ff0, B0(st[0x50]) ^ 0x95)
           ^ T4(ctx, T3950, u32(st[0x2d0]) ^ 0xDF)
           ^ u32(st[0x90]))
    st[0x90] = v18
    v19 = (T4(ctx, T46a0, u32(st[0x48]) ^ 0x46)
           ^ T4(ctx, T2ff0, B2(v18) ^ 0x75)
           ^ u32(st[0xd8])
           ^ T4(ctx, T4ac0, HB(a3) ^ 0x54))
    v20 = (T4(ctx, T46a0, B1(st[0x90]) ^ 0xAD)
           ^ T4(ctx, T3950, u32(v10) ^ 0x7C)
           ^ T4(ctx, T4ac0, HB(v16) ^ 0x15)
           ^ u32(st[0xc8])
           ^ T4(ctx, T2ff0, B2(v12) ^ 0xC4))
    v21 = (T4(ctx, T2ff0, B2(st[0x2f0]) ^ 0x18)
           ^ T4(ctx, T4ac0, HB(st[0x280]) ^ 0x2F)
           ^ u32(v11))
    st[0x50] = v21
    st[0x280] = B0(v21)
    v22 = B1(v21)
    v23 = v21
    st[0x298] = v16
    v24 = B0(v16)
    st[0x2d0] = B1(v16)

    v25 = ctx[S2_off + (u32(st[0x3e8]) & 0xFF)] ^ 0x4D
    v26 = ctx[S2_off + (u32(st[0x6f0]) & 0xFF)] ^ 0x4D
    v27 = u32(u32(u32(u32(v25 - u32((2*v25) & 0x4A)) << 16) + 0x6F250000) ^ 0x6F250000)
    v28 = u32(u32(u32(u32(v26 - u32((2*v26) & 0xFFFFFFD6)) << 8) + 0xA5FFEB00) ^ 0xA5FFEB00)
    v29 = u32(u32(u32(v27 - u32((2*v27) & 0x54120000)) + 0x2A0901A0) ^ 0x2A0901A0) \
        | u32(u32(u32(v28 - u32((2*v28) & 0x44B80600)) + 0x225C034B) ^ 0x225C034B)
    v30e = ctx[S2_off + (u32(st[0x4f0]) & 0xFF)] ^ 0x4D
    v30 = u32(u32(u32(v29 - u32((2*v29) & 0x11959790)) + 0x8CACBC8) ^ 0x8CACBC8) \
        | u32(u32((-2*(v30e & 0x63)) + v30e + 291523171) ^ 0x11604A63)
    v31 = u32(u32(u32(u32(v30 - u32((2*v30) & 0x45BD96)) << 8) + 0xA2DECB00) ^ 0xA2DECB00)
    v32 = ctx[S2_off + (u32(st[0x4f8]) & 0xFF)] ^ 0x4D
    v33 = u32(u32(u32(v31 - u32((2*v31) & 0xF051FE00)) + 0x7828FF88) ^ 0x7828FF88) \
        | u32(u32(u32(v32 - u32((2*W(v32)) & 0x102)) + 0x57168781) ^ 0x57168781)
    v34 = u32(u32(v33 - u32((2*v33) & 0xC1CBCB4C)) + 0x60E5E5A6) \
        ^ T4(ctx, T2ff0, u32(v8) ^ 0x84) \
        ^ T4(ctx, T4ac0, HB(st[0x2a8]) ^ 0x39) \
        ^ T4(ctx, T3950, u32(st[0x218]) ^ 0x4F) \
        ^ T4(ctx, T46a0, u32(st[0x268]) ^ 0xA4)
    inner = u32(B0(u32(v33 - u32((2*v33) & 0x4C)) - 90)
                ^ B0(T4(ctx, T2ff0, u32(v8) ^ 0x84))
                ^ B0(T4(ctx, T4ac0, HB(st[0x2a8]) ^ 0x39))
                ^ B0(T4(ctx, T3950, u32(st[0x218]) ^ 0x4F))
                ^ B0(T4(ctx, T46a0, u32(st[0x268]) ^ 0xA4)))
    st[0x48] = (T4(ctx, T46a0, B0(v22) ^ 0xB5)
                ^ T4(ctx, T2ff0, B2(v17) ^ 0xD7)
                ^ T4(ctx, T3950, inner ^ 0x14)
                ^ u32(st[0xc8])
                ^ T4(ctx, T4ac0, HB(v15) ^ 0x5D))

    v35 = u32(st[0x590])
    v36 = B0(st[0x90])
    v37 = u32(st[0x90])
    st[0x90] = (T4(ctx, T46a0, u32(st[0x390]) ^ 0x27)
                ^ T4(ctx, T4ac0, HB(v23) ^ 0x0D)
                ^ v35
                ^ T4(ctx, T2ff0, B2(v34) ^ 0xF3))
    v38 = T4(ctx, T46a0, B1(v34) ^ 0x9A) ^ T4(ctx, T3950, u32(st[0x3c0]) ^ 0xC8)
    v39 = T4(ctx, T4ac0, HB(v37) ^ 0x5D) ^ v35 ^ T4(ctx, T2ff0, B2(st[0x290]) ^ 0x74)
    v40 = B0(v17)
    v41 = B1(v17)
    v42 = v17
    v43 = u32(u32(st[0x258] - 648151040) ^ 0xD95E0000)

    # ---- v44-v64 ----
    v44_ = ctx[S2_off + (u32(st[0x708]) & 0xFF)] ^ 0x4D
    v44 = u32(u32(u32(v44_ - u32(2*(v44_ & 0x73))) << 8) + 443708160) ^ 0x1A727300
    v45 = u32(u32(u32(v43 - u32((2*v43) & 0x269A0000)) + 323848524) ^ 0x134D894C) \
        | u32(u32(u32(v44 - u32((2*v44) & 0x167A3C00)) + 188554910) ^ 0xB3D1E9E)
    v46 = ctx[S2_off + (u32(st[0x400]) & 0xFF)] ^ 0x4D
    v47 = u32(u32(u32(v45 - u32((2*v45) & 0x7020624C)) + 940585254) ^ 0x38103126) \
        | u32(u32(u32(v46 - u32((2*v46) & 0xFFFFFFAE)) + 1198151639) ^ 0x476A57D7)
    v48 = u32(u32(u32(u32(v47 - u32((2*v47) & 0x4AA12E)) << 8) + 626038528) ^ 0x25509700)
    v49 = u32(u32(v48 - u32((2*v48) & 0xCEA1C000)) + 1733353597)
    v50 = ctx[S2_off + (u32(st[0x380]) & 0xFF)] ^ 0x4D
    v51 = u32(v49 ^ 0x6750E07D) | u32(u32(u32(v50 - u32((2*v50) & 0xE)) + 394757639) ^ 0x17878607)
    v52 = u32(u32(v51 - u32((2*v51) & 0xCDBEB032)) + 1725913113)
    v53 = (T4(ctx, T46a0, u32(st[0x2d8]) ^ 0x7C) ^ v52
           ^ T4(ctx, T3950, v36 ^ 0xF6)
           ^ T4(ctx, T4ac0, HB(st[0x250]) ^ 0x7C))
    v54 = (T4(ctx, T46a0, v41 ^ 0xFB) ^ T4(ctx, T2ff0, B2(st[0x270]) ^ 0xEF)
           ^ T4(ctx, T4ac0, HB(v34) ^ 0x0B) ^ v52)
    v55 = u32(st[0xd8]) ^ T4(ctx, T4ac0, HB(v42) ^ 0x0F) ^ 0x46AEA1
    v56 = T4(ctx, T2ff0, B2(st[0x50]) ^ 0x70) ^ 0x2F5CCE55
    v57 = u32((v56 & v55) - u32((2*(v56 & v55)) & 0x253C4B4C))
    v58 = T4(ctx, T3950, v40 ^ 0x38) ^ u32(st[0x90])
    P59 = u32((u32(2*v57) + 624708428) ^ 0xDAC3B4B2) + 2
    v59 = u32(P59 ^ 0xFDFBDE6F) + u32(v55) + u32(v56) + 1065498421 + u32(2 * (P59 & 0xFDFBDE6E))
    v60 = T4(ctx, T3950, v24 ^ 0xBF) ^ v19
    v61 = T4(ctx, T3950, u32(st[0x288]) ^ 0x9E) ^ T4(ctx, T46a0, u32(st[0x2d0]) ^ 0x97) ^ v39
    v62 = u32(u32(v59 - u32((u32(2*v59) + 84137144) & 0x2492A88C)) - 724877662) ^ v38
    v63 = T4(ctx, T2ff0, B2(st[0x298]) ^ 0xA3) ^ v53
    v64 = T4(ctx, T3950, u32(st[0x280]) ^ 0x28) ^ v54

    # ---- v65-v87 (MBA mixing) ----
    v65 = u32(u32(st[0x48]) ^ 0x4AB8AF80) + u32(u32(st[0x48]) ^ v20 ^ 0x31D443C4)
    v66 = u32(u32(v65 ^ 0xFDB576FF) + u32(v20 ^ 0xB547507F) + u32(2*(v65 & 0xFDB576FF)) - 507357199)
    v67 = v62
    A68 = u32(v64 ^ 0x0DC927AB) + u32(v64 ^ v63 ^ 0x482D8CA3)
    v68 = u32(u32(A68 ^ 0x75B3FF42) + u32(v63 ^ 0xF236D854) + u32(2*(A68 & 0xF5B3FF42)) - 1974730561)
    B69 = u32(v61 ^ v58 ^ 0x686D45AE) + u32(v58 ^ 0x38F593ED)
    v69 = u32(u32(u32(B69 ^ 0xF7D6FDCF) + u32(v61 ^ 0xC70A6C12) + u32(2*(B69 & 0xF7D6FDCF)) + 136905266) ^ 0x5EFDFEBA) \
        + u32(2 * (u32(u32(B69 ^ 0xF7D6FDCF) + u32(v61 ^ 0xC70A6C12) + u32(2*(B69 & 0xF7D6FDCF)) + 136905266) & 0xDEFDFEBA))
    v70 = u32(u32(-1354390625 * v66) - u32((u32(1586186046 * v66) + 148019486) & 0x54603596) - 291936422)
    C71 = u32(v62 ^ v60 ^ 0xC81D1646) + u32(v62 ^ 0x304816C7)
    v71 = u32(u32(-572832135) * u32(u32(u32(C71 ^ 0x1FDE8EEB) + u32(v60 ^ 0xF2E4DD8A) + u32(2*(C71 & 0x1FDE8EEB)) - 222211952)))
    v72 = u32(v71 + u32(v70 ^ 0xD5CFE534) - 604790202)
    v73 = u32(u32(-1552853171 * v69) - u32((u32(1189260954 * v69) + 2078169116) & 0xDE38E6A0) - 1391747234)
    E74 = u32(v68 + 984505311)
    v74 = u32(v73 ^ u32(u32(-958771333 * E74) - u32((u32(-1917542666 * E74) + 334763446) & 0x3498EBE4) + 1682342093))
    v75 = u32(v74 ^ v70)
    Q76 = u32(u32(v74 ^ 0x755006A2) - v72 - 537026833)
    v76 = u32(Q76 ^ 0x7F97FBB7) + u32(2 * (Q76 & 0xFF97FBB7))
    R77 = u32(v73 ^ 0x6F1C7350)
    v77 = u32(v75 ^ u32(u32(R77) + 2146327243 - u32(v71 + u32((u32(2 * u32(R77 - v71)) + 135526740) & 0xF7C8BC42)))) ^ 0x24844248
    S78 = u32(v77 + u32(v75 ^ 0x5F601C69))
    v78 = u32(u32(S78 ^ 0x5EAF75E7) + u32(2 * (S78 & 0xDEAF75E7)))
    T79 = u32(v76 - v78)
    v79 = u32(u32(T79 + 1508690144) - u32((u32(2*T79) - 1104219040) & 0xF5AA9D60))
    v80 = u32(v64 ^ v79)
    U = u32(v76 - v78)
    st[0x90] = B0(u32(v64 ^ u32(u32(U - 32) - u32((u32(2*U) + 96) & 0x60))))
    st[0x218] = B1(u32(v64 ^ u32(u32(U - 14112) - u32((u32(2*U) - 2976) & 0x9D60))))
    st[0x50] = v80
    V81 = u32(v77 + u32(v79 ^ 0x852AB14F))
    v81 = u32(u32(V81) + 1119217315 - u32((u32(2*V81) + 2) & 0x856BCD44))
    W82 = u32(v77 + u32(v79 ^ 0x4F))
    v82 = B0(u32(v58 ^ u32(u32(W82) - 93 - u32((u32(2*W82) + 2) & 0x44))))
    st[0x250] = B1(u32(v58 ^ v81))
    v83 = u32(v58 ^ v81)
    X84 = u32(v72 - v76 + u32(v81 ^ 0x42B5E6A2) - 1617273656)
    v84 = u32(u32(v72 + u32(v81 ^ 0x42B5E6A2)) - 71678430 - u32(v76 + u32((u32(2*X84) & 0xB83FD2B4))))
    v85 = u32(u32(st[0x48]) ^ u32(u32(v78 + u32(v84 ^ 0xA3E016A5)) - u32((u32(2*u32(v78 + u32(v84 ^ 0xA3E016A5))) + 1117852724) & 0xC3F87424) + 55362604))
    st[0x48] = B0(v85)
    st[0x258] = B1(v85)
    v86 = u32(v84 ^ v67)
    v87 = B0(v84 ^ v67)

    # ---- v88-v112 (single-byte table round) ----
    v88 = T4(ctx, T4ef0, B1(v84 ^ v67) ^ 0x74) ^ T4(ctx, T3410, HB(v80) ^ 0x34)
    v89 = ctx[S2_off + (u32(st[0x3f8]) & 0xFF)] ^ 0x4D
    v90 = u32(u32(u32(u32(v89 - u32((2*v89) & 0xFFFFFFCE)) << 16) + 1927741440) ^ 0x72E70000)
    v91 = u32(u32(v90 - u32((2*v90) & 0x656E0000)) + 850878913)
    v92_ = ctx[S2_off + (u32(st[0x760]) & 0xFF)] ^ 0x4D
    v92 = u32(u32(u32(u32(v92_ - u32(2*(v92_ & 0x48))) << 8) + 692537344) ^ 0x29474800)
    v93 = ctx[S2_off + (u32(st[0x5d8]) & 0xFF)] ^ 0x4D
    v94 = u32(v91 ^ 0x32B761C1) | u32(u32(u32(v92 - u32((2*v92) & 0x6C21A00)) + 56692118) ^ 0x3610D96)
    v95 = u32(u32(u32(v94 - u32((2*v94) & 0xAD21DF96)) + 1452339147) ^ 0x5690EFCB) \
        | u32(u32(u32(v93 - u32((2*v93) & 0xFFFFFFA4)) + 546806738) ^ 0x20979BD2)
    v96 = u32(u32(u32(u32(v95 - u32((2*v95) & 0x84D9B8)) << 8) - 1033053184) ^ 0xC26CDC00)
    v97 = ctx[S2_off + (u32(st[0x548]) & 0xFF)] ^ 0x4D
    v98 = u32(u32(u32(v96 - u32((2*v96) & 0x20181200)) + 269224321) ^ 0x100C0981) \
        | u32(u32(u32(v97 - u32((2*v97) & 0x22)) + 337476881) ^ 0x141D7D11)
    t_v99_1 = T4(ctx, T3d70, B2(v85) ^ 0xFD)
    t_v99_2 = T4(ctx, T4290, v82 ^ 0xF1)
    t_v99_3 = u32(u32(v98 - u32((2*v98) & 0xCDB35EAC)) + 1725542230)
    v99 = t_v99_1 ^ t_v99_2 ^ t_v99_3 ^ v88
    v82 = B0(u32(st[0x190]) ^ B2(v99))
    v100 = ctx[S2_off + (u32(st[0x430]) & 0xFF)] ^ 0x4D
    v101 = ctx[S2_off + (u32(st[0x700]) & 0xFF)] ^ 0x4D
    v102 = u32(u32(u32(u32(v100 - u32((2*W(v100)) & 0x10E)) << 16) + 663158784) ^ 0x27870000)
    v103 = u32(u32(u32(u32(v101 - u32((2*v101) & 0x76)) << 8) + 367672064) ^ 0x15EA3B00)
    v104 = u32(u32(u32(v102 - u32((2*v102) & 0x39A0000)) + 30242461) ^ 0x1CD769D) \
        | u32(u32(u32(v103 - u32((2*v103) & 0xED1CD400)) + 1989044914) ^ 0x768E6AB2)
    v105a = ctx[S2_off + (u32(st[0x578]) & 0xFF)] ^ 0x4D
    v105 = u32(u32(u32(v104 - u32((2*v104) & 0x5003263C)) + 671191838) ^ 0x2801931E) \
        | u32(u32((-2*(v105a & 0x7D)) + v105a + 1584867709) ^ 0x5E77297D)
    v106 = u32(u32(u32(u32(v105 - u32((2*v105) & 0xF90E0)) << 8) + 130576384) ^ 0x7C87000)
    v107 = u32(u32(v106 - u32((2*v106) & 0x82DC2A00)) + 1097733493)
    v108 = ctx[S2_off + (u32(st[0x510]) & 0xFF)] ^ 0x4D
    v109 = u32(v107 ^ 0x416E1575) | u32(u32(u32(v108 - u32((2*v108) & 0xFFFFFF90)) + 1889216968) ^ 0x709B29C8)
    v110 = (T4(ctx, T4ef0, u32(st[0x258]) ^ 0x1A)
            ^ u32(u32(v109 - u32((2*v109) & 0x29A376E8)) + 349289332)
            ^ T4(ctx, T3d70, B2(st[0x50]) ^ 0xA0)
            ^ T4(ctx, T4290, v87 ^ 0x7A)
            ^ T4(ctx, T3410, HB(v83) ^ 0xE4))
    v111 = (T4(ctx, T4290, u32(st[0x90]) ^ 0xE0)
            ^ T4(ctx, T3d70, B2(v86) ^ 0x3A)
            ^ T4(ctx, T3410, HB(v85) ^ 0x83)
            ^ T4(ctx, T4ef0, u32(st[0x250]) ^ 0xEB))
    v112 = (T4(ctx, T4290, u32(st[0x48]) ^ 0x1F)
            ^ T4(ctx, T4ef0, u32(st[0x218]) ^ 0x38)
            ^ T4(ctx, T3d70, B2(v83) ^ 0xA7)
            ^ T4(ctx, T3410, HB(v86) ^ 0x75))

    # ---- final round (S1 reads -> plaintext) ----
    # LOBYTE(v107) = S1[byte([v7-376dec=0x178] ^ HB(v99) ^ 0x0E)] ^ 0x76
    pt0 = S1read(ctx, B0(u32(st[0x178])) ^ HB(v99) ^ 0x0E) ^ 0x76
    # v113-v118: S2 reads (NO ^0x4D)
    v113 = ctx[S2_off + (u32(st[0x4d8]) & 0xFF)]
    st[0x90] = ctx[S2_off + (u32(st[0x5c0]) & 0xFF)]
    v114 = ctx[S2_off + (u32(st[0x640]) & 0xFF)]
    v115 = ctx[S2_off + (u32(st[0x770]) & 0xFF)]
    v116 = ctx[S2_off + (u32(st[0x780]) & 0xFF)]
    st[0x48] = ctx[S2_off + (u32(st[0x560]) & 0xFF)]
    v117 = ctx[S2_off + (u32(st[0x740]) & 0xFF)]
    v118 = ctx[S2_off + (u32(st[0x348]) & 0xFF)]
    # output buffer pointer (1896 dec = 0x768)

    # plaintext writes: *(v119 + [v7-X]) = S1[...] ^ 0x76
    # out offset slots: 120=0x78,560=0x230,152=0x98,528=0x210,408=0x198,176=0xB0,432=0x1B0,608=0x260,
    # 544=0x220,344=0x158,424=0x1A8,416=0x1A0,448=0x1C0,440=0x1B8,696=0x2B8,736=0x2E0
    pt = {}
    pt[st[0x78]] = pt0
    pt[st[0x230]] = S1read(ctx, B0(v82) ^ 0x93) ^ 0x76
    pt[st[0x98]] = S1read(ctx, B0(st[0x118]) ^ B1(v99) ^ 0x23) ^ 0x76
    pt[st[0x210]] = S1read(ctx, B0(st[0x3e0]) ^ B0(v99) ^ 0x2C) ^ 0x76
    pt[st[0x198]] = S1read(ctx, B0(st[0x160]) ^ HB(v110) ^ 0x7C) ^ 0x76
    pt[st[0xb0]] = S1read(ctx, B0(st[0x188]) ^ B2(v110) ^ 0x9B) ^ 0x76
    pt[st[0x1b0]] = S1read(ctx, B0(st[0xe0]) ^ B1(v110) ^ 0x37) ^ 0x76
    pt[st[0x260]] = S1read(ctx, B0(st[0x120]) ^ B0(v110) ^ 0x0E) ^ 0x76

    # ---- second half S2 chains + plaintext ----
    v120 = u32(u32(u32(B0(v118 ^ 0x4D) - u32(2*(B0(v118 ^ 0x4D) & 0x60))) << 16) - 547356672) ^ 0xDF600000
    v121 = u32(u32(u32(B0(v115 ^ 0x4D) - u32(2*(B0(v115 ^ 0x4D) & 0x6D))) << 8) - 2140443392) ^ 0x806B6D00
    v122 = u32(u32(u32(v120 - u32((2*v120) & 0x43E80000)) + 569701879) ^ 0x21F4F5F7) \
        | u32(u32(u32(v121 - u32((2*v121) & 0xC83EAA00)) + 1679775141) ^ 0x641F55A5)
    v123 = u32(u32(u32(v122 - u32((2*v122) & 0x1518E55A)) + 176976557) ^ 0xA8C72AD) \
        | u32(u32(u32(B0(v116 ^ 0x4D) - u32((2*B0(v116 ^ 0x4D)) & 0x16)) + 493261067) ^ 0x1D66910B)
    v124 = u32(u32(u32(u32(v123 - u32((2*v123) & 0x640D4E)) << 8) + 839296768) ^ 0x3206A700)
    v125 = u32(u32(u32(v124 - u32((2*v124) & 0xA1FFFC00)) + 1358954085) ^ 0x50FFFE65) \
        | u32(u32(u32(B0(v117 ^ 0x4D) - u32((2*B0(v117 ^ 0x4D)) & 0x7C)) + 1808961342) ^ 0x6BD28F3E)
    v126 = u32(u32(u32(v125 - u32((2*v125) & 0xA1CA8FBE)) + 1357203423) ^ v112)
    pt[st[0x220]] = S1read(ctx, B0(st[0x100]) ^ HB(v126) ^ 0x38) ^ 0x76
    pt[st[0x158]] = S1read(ctx, B0(st[0xd0]) ^ B2(v126) ^ 0xAF) ^ 0x76
    pt[st[0x1a8]] = S1read(ctx, B0(st[0xf8]) ^ B1(v126) ^ 0xCB) ^ 0x76
    pt[st[0x1a0]] = S1read(ctx, B0(st[0x108]) ^ B0(v126) ^ 0xA5) ^ 0x76
    v127 = u32(u32(u32(B0(v113 ^ 0x4D) - u32((2*W(v113 ^ 0x4D)) & 0x138)) << 16) - 862191616) ^ 0xCC9C0000
    v128 = u32(u32(v127 - u32((2*v127) & 0xF73A0000)) + 2073892185)
    v129 = u32(u32(u32(u32(v114 ^ 0x4D) - u32((2*u32(v114 ^ 0x4D)) & 0xFFFFFFDC)) << 8) + 1970662912) ^ 0x7575EE00
    v132 = u32(v128 ^ 0x7B9D1559) | u32(u32(u32(v129 - u32((2*v129) & 0xA0540A00)) + 1344931139) ^ 0x502A0543)
    st48x = u32(st[0x48] ^ 0x4D)
    v133 = u32(u32(u32(v132 - u32((2*v132) & 0xAE801214)) + 1463814410) ^ 0x5740090A) \
        | u32(u32(u32(st48x - u32((2*W(st48x)) & 0x15E)) + 780077999) ^ 0x2E7F0BAF)
    v134 = u32(u32(u32(u32(v133 - u32((2*v133) & 0xCB8076)) << 8) + 1707096832) ^ 0x65C03B00)
    st90x = u32(st[0x90] ^ 0x4D)
    v135 = u32(u32(u32(v134 - u32((2*v134) & 0xF4CDD000)) + 2053564580) ^ 0x7A66E8A4) \
        | u32(u32(st90x - u32(2*(B0(st90x) & 0x4A)) + 1490959946) ^ 0x58DE3E4A)
    v136 = u32(u32(u32(v135 - u32((2*v135) & 0xB3F0166)) + 94339251) ^ v111)
    pt[st[0x1c0]] = S1read(ctx, B0(st[0xf0]) ^ HB(v136) ^ 0x6D) ^ 0x76
    pt[st[0x1b8]] = S1read(ctx, B0(st[0xe8]) ^ B2(v136) ^ 0xD5) ^ 0x76
    pt[st[0x2b8]] = S1read(ctx, B0(st[0x410]) ^ B1(v136) ^ 0x0C) ^ 0x76
    pt[st[0x2e0]] = S1read(ctx, B0(st[0xc0]) ^ B0(v136) ^ 0xC9) ^ 0x76

    # ---- R3 tail: CBC state pass-through (0x1d9430-0x1d94da) ----
    # 把 SubBytes 输出槽低字节复制到 S1 索引槽 (字节写, 供下一块 R3 的 S1 索引使用)
    tail_map = [(0x120,0x60),(0xd0,0x168),(0x100,0x130),(0x160,0x238),(0x190,0x68),
                (0x118,0x70),(0xf8,0x170),(0x178,0x58),(0xe0,0x228),(0xc0,0x2a0),
                (0xe8,0x248),(0xf0,0x440),(0x188,0x200),(0x410,0x240),(0x3e0,0x150)]
    for dst, src in tail_map:
        st[dst] = (st.get(dst, 0) & 0xFFFFFF00) | (B0(st.get(src, 0)))
    return st, {'v99':v99,'v110':v110,'v111':v111,'v112':v112,'pt':pt,'v85':v85,'v82':v82,'v88':v88,'v98':v98,'v84':v84,'v67':v67,'v80':v80}
