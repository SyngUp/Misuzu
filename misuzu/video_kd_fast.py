"""Fast pure-Python derivation of the FairPlay video KD table block.

This is the verified polynomial-inversion lifting of the video KD state VM
(Solution (13)), generalized to derive key2/key3 from the 820-byte persistent
key and to accept a 448-byte extended content-key payload obtained from a
live CKC.  The challenge-domain entry point ``solve(persistent_key)`` keeps the
original contract; ``solve(persistent_key, extended_payload=...)`` supports
live FairPlay sessions whose persistent-key wrapper has session-specific
key2/key3 values.
"""
import struct

_A85 = "!#$%&()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwx"
_BLOB = "!!L;F%4>@<3`VQhcjia6`Ta*XU/`;OO@&$Pv9eF?P>FH4!0kt7/n5:9f4cNm*8(bwL_bA<qpN>LO<^Tdun_#8MD>`_!<NIPfjuW^LJ5d!e)U_msD3KcJPD,b7EtvK%m%I2s[IrQL.l(ll<`Jkq;?tdqcs1V!*9-qb,P[D8aZc_!*$+p8`FM_LJ6]&1KLiZijIiBddt<V*)TkB3!ea/Lcd`V!!!!#g[^NHqIuEbUeK`sFCIL=!0m_N#s&SE!0mo$,s$&EDdFdo!>lK^b3F-Xa`68/8wvxp!YlCof^n:0v9o]g!Xt=b(rh%U$#YL*>Q*,g!*dus/@GO+!uu>%0L]No.a)3R9T9Sq8m5RmMEG>16;2ut!ciJ00LWd=#;l4=oG9!C!)sZ-a`>>,UeO#Ds`X6<G:H?o-C>6GMU1gv-<5_cKO-B:)MLK3bG[Bg!.K1]03$wUPH6n.Lcg<E<`lGP!0l109H(Ous*4i:msF/B?LL^q!LKQQ7N+SIq.X(Xuq`tolP@H!u6RP#d=5/77id)Q:UTu/+dQJSsmu0Fs*u4[!X3i[O$axm=&dJ8KNg$&lY+l:!)H<OPAkQmLK)4I(/DZxmE`(N!E0LxcYTHg2`llJ-s;*`7u%7KO]D#Tv:Y.:o5p]HlZa_6!MB5a(ti,FsZnJaL/*=ClIpJB!Y[RB!YlZ[ls^oGLR@Z/!+Pc+.vY*5sClkJfls,d&ih<BGG54KAnOA%!YccDd-=<p$#=Im8&UV8buc94$cZGH*qfc(LdvuBsJ)>A!)xUK!*%l6$iRhVs(LUAldgX^7f?_6nalJJ(0,WaLeU:%<1bLx$cVPX,fO?LhHv%x&YQG2:qutL$opk<qiGB7s<q;s[9wa!,aN>WJZAk)!c;V<=>seh8Nnf_pPx]C,[U$G+Nwg&!1)lPP=wgLMDC5jkH&B)%r3.#b:fxe28DdEHhJU7!!KoJ7W#kKO,WYdlbV^*$;haibJ&39MEYERBT,<5!!ZRvE%fAG[SpGT]RRr[rFl=i!#];nLdvmT[=/9qQh>N(QXD#sjCk6P9$Dk]lu2BJ1i:Q/B9$tXAlWAQ!JJNZE!cQ_=vI`FgN(q!/ngc?nSH90!.wLhQC5iKl@7Fa[S0MDO;<L3AmYTOLJ5S%B+YU-qpOQZeoPhg(tV5YQ=q;6*N^+mb@p2SsH<dik[W_K?WXXU+n_Pxc!ErB@<-HP7d,fHLeD*BE(UiGsX&fpA]j+X)P6*B$dP2l7&Jx=VUd#JE&+js7t4<r!1qR^uu>#Pn9C1XsD=m0MDFb.(T[g*if,4%LeD[5aOnU-..ef6!C3,J<H]p-s(R2]+KL)g2kkVS/627Yg#3@<a),0v)d%p5p6X!;OlBxNg#EluPAE&dMD>TEQPuEYc_ssq!hN*/&.+6&<a(SF#I%WZ4FJJd!7v1j;MdTi9u_]bmt;vIb,KIn8&U5N+]iZ>2NT@sQB#<U>Dx/1amhMh#8+SQ)GGan.;X>>CXEB$nT>&6%Cp+)luX@+V]<EC%54pbD-OIgO:w4C!.+!YKwS]o8lc4g9pXb$:N#5<!*4bM7<&;NpoV[,iMnM]!!h*tPt`+e9m1jo;Uo5];q8[A!1_NFl-4u+sE._E2g%YDCOu8U.b@Nu=1,oc2iC[3un:?aN%_eeuxm5t%5>Jq-Yr(5!:K:(8loq3bjl;hUg<98l!VOqO;9j3&dg#,T+)Ax$F*k8[spjd!vWRN[hMIN7?(xeds+@8K-R!A7omEh)::2XL_mhVCK)D1qpoCO!#-_r(tV#N$9u#-sZsmFa^l2A,0gmXi;ND/!=<Ia^Qbd]P=vCQLc2u-/2I<(ir9j!L`;@Mt5$hv^[bkSl=fWTdZR<vE!1gir#hbuP4DYAt:%%pl7C_*4$rs1W*CH^)x3Xr,(s9#L_uEb%?H%)>8w[L!#:m^lCuH1$ZsMH#*DT:?Mbrg!)sZ+Lc7QHfP63WV[]4tsXo?<!L2tOlI%<<[t1iT4A%wbsQXM+!7LQ&!SM`3!aPE[$[:^N$ln-v/@E9%lo6)CZ#ZOc7*Y:kqJD6+7pf%`G%Sduk@n-rsZkn9kxxu$Fg>P82i=>SO$f-]n&6[i0KpLVlYw-R!-x2JeEV5d=*S1XOI#=49.`vml7SIN.s[l:#2oTh(Cq#p-Atu;Dww%c/-5i)I7=8XL_l`xau3jtDx31ebNQs.d_9X*dAq7T.Sv+c!1_PM!&)u]qP^DNL.pFD#A_OSLHPWu$i4M)$sh0I0+EIOEhK%NLJ7FE&MJM]qUC5Up[tA//1+>8*KuGtAm9x6F8!K7DjgjSMC^:p)ax.=r*m#ed;?a.1oR0tX=w/(-Xb5k),t:R=%bd4chASF1i6Wh<c)>:LjqgYl!`ek2I*q@4$rrG(fd&D[oV/fP@+[;As[!jiJx0?2]b?Z$ZP3B1[[K)/U@]mDxtblK^Go:!A/PR.kjZ=Dx$;30p[Y#::7pQEu!oH9B:tMDai+j!%H$8b>=9S!#!qwbH$_Qd-PRP#;LQCB+BJaR;+xAqu7&4&V&d>.==tmM/-4?Bgn$&!46als*B%t?VO%)+TB5Ps[No26@OM0&ID]eQOVlo#W;O)4$rt%P@-CS!0`q#j1*W6(4O&F`&MKfB+5SB#=K#*![E#Fu00upflrJ-E`Rb)##QsrAmp^$l?&1$dx0M5ED.!!IT1m+!$J;_=1;.47u&%0oQ_Z/!?ajW-Iqg*lGxfkdV<@SL_efJQAQ:/sD_%>k`nK>rC(8othA)G-rsi;a[hegkjngL.VpZ%::8v+))(<+E#m;^kjngwH-]TWP@u8+LcBmV!%O%m-W(KLqY]8GQH23n!1*$UP@w28#SQO;lUSPn+1M<SLdtWgS9lR3.e]OD%0h/d2]Z6wTiu&vb>4B2L`Bcm_^B#bb]5Qx=A/`&]mMYqQ:xse1p<]#v3qm.$^c^Otjq@W!%cVx!YTcHpj1p.k%Q3hb@RC^b=]Hkq.PIu8l_v[8.Fe!84*u=8&Tu+7w%TN%m%(YAr_kpOD[3u4%Zb/iHKPCUeuSI30;w_t9Sj`!!PvF#!N5NiFxM=iTcefTPlgRP@vm/m.G>#!ssMGkNY_oHma:7LeSn=k%hmDs=jjr?-f%2b-#_KVAES[.G2u^,0ghc=1^^vc<v4h!7H$9n6o`BuuG2x#>`v^:::(o;7QW%:XA5xVe0we.86C`!OKe6GYA*D-ASqR,(uOhYaqR+,IDE$7q]HM.D>5ag?aAh97?SB!/bwdN.Dieg8^p<=S)]6$f+MA0#WL#$$MF4Vb=h<O@+[fFb8O?b&@cIL`:BTpw*2M!+Z3N!0c;(.@[saL9fZb*nal=T25dLVs]PJW;!G<J_!pCDuAC^L.w3TMGO<o!L>pUR%s5L3o0/[Le!t4(EtE!fqA#^S1pQs1N%GQqo&EI7s:qbk@^Ht+5kc4McE5<->sphP.!kKOm/`*64DktMC]e3b=J?bbH85;!*CZ78r!*Fe7d;TL_m]]`fEM:r#mV4E,T^443YWGnC@n4N1HYWM&<s+=8TmSpPPNhVU+tF<1JV%!u-:Yq/,Z[]^m7X#Qh1D=Swc9(2O8N9#])A#fub6D7VVwJf-]pE&0lS--L]#%nv9<utNZdqMt?q!7xb@)UIGXM+nMRP>E4Sl!?o=-R8mqFM/hqIEXgjMDLWPtD9O#u_]D,GLZ,*2Gtsg!1W/Kb:D%!#.QhS%qrxEEoc$Q8PDuWVcEd?q%7:h!-5VhLeP+`LL`UHi-71Om9>78!<Di=nRfmcv&v]p9TBrC7o*`rtB,d*/561opJI39lKFIlqWW^o()3w2cxnAe!?@F_Q>g)nqk@ZeVMpJ_MRE9U)F#uJrlcZSn,u36!c=mQ3,T)RAktR$BC!W?,.C6uAlZ#QBvV,%7t%7S`d_04@15I1bsE`&qk1l/!XWt.!!3`(d,]DAA4xb#LePAw@>Q/q=0Me17U3d-#XBvInt*=Q7U*<,Sje:ZL&-!%LeF@nlp25/qIrj$lsgdP2`Avf7SHY+.9$H=acNnTL`=Wq+1!A<)HFYd1fbgN0HIxm$bBPD!(s9qLdlb=-V^c-`SNrr.@T*t_pB.a46-g=5+?:2*g`Dglp>.47h:9mtqB4NQI8$(.w3B?d<PHY$WZ;/(;@lZb>xva7t#xdMF$P9<a1jdb!5,7L_k(m!8k,hqM6..50_._LceCg!(-bcl=qKEMM_2]i0)Y[!>?U>LdqhwuE4JUqN?*fVCS9Z^3Mr8aJXjbDLt2cAt@$&eYRF1/dH>feSb$0#ep@9qm#C?k,/F^!5ok3g9iF]O?Q$q!(RvQlZaU3!>@D:mt)g-qmGqEkSl6Q(`,f:7ofRw!ha3T8q(aJl8e(Z$^pUL(iMx2-sh%d,S!tp!%ZUj<`]+2bPf17M_rbHRuh)DXx6tp0.xUU::9i,`G&_XbAe_b$U0)Jgfoqr5J(hs8nl^Vb@sV]=lq$uHtHfW7o/oYAr`qRdw>SfDe=rJcG0TVEYB]/%78<Y,O_rAoLckY!+Pd&!<:OE][TxBsAo+#nE>_gd()m*le@[H!/)M/#-]8`Zj!80$]YXVI5,Hf@?:W0gNA:sZHWa(=+_KP3&?4j$2NGZ-Pv5ULduh>4>S-<).<km6tZnw%v0rd7[LrFZ1hIu:=l2xe[Wlj^1tf0Vcgjjij.V>%r.jZftMAg!2DW,b3F0VV+gre:=jfZO<tu_ltep^JPFNrL_b[.,*!43-QQ/BkM=jc/[Yb5**Y0K4:Bf68B4oMK*+5]?t_QN@;6=6^;loLAsVZ(PT1%]l`w#?LdsxG14pj>?;Cgq(H`l+An]*iM%#=Hv$sAx.oj35pBgrTP>FPP!F*)0QsMJs-;Lf:/r6Uu%H#KNVN-Xo)N&+e!T_aTYq=mNJq!4A^9EbU#J@CNg76WNcnbYV!1-&*HmPOXO?J1h,u4oC/1g`J#Jh]Zh&lkQ$UtB%7ZDwdK(XXvOd:ijO@+<j-U[T-Lc]u2PCUNu=iYMRWFbm/aS;$H%&aLi-DBfC(5euw4$t&jku[)B)&eQ=ugZ+591hL6BA!,7AefjH-=7IN//hl]!_X-gbU6PO9:,`>aesWakI/VD,j/Jb`We%G!>B_n[-JoD::3G4)d,[KDwwIed%uJ%(/I9YUVnVt;q9d^P@u?Yb_xCZ7oqngQ=lf2,%E;=,E4/j2cO#PS/Quw$uk3,(6OI9`e`#Rg?Jl>O.r#TLc8]-!XP4/pV&+;LeMcb2r]V?0Pq%P`e!bn;sk0*rGZL$!1aR%e,60LM+iroL`BIdl&pYNlDi>%j0/^m!:I.<s/xQotA/lG%k5_wv9EZRLcAc.ts@ue:*)Z6!TfR;s(pZ5-SBr<<f9-j7SEj7W2BdjO<TZs7]sN5kjwO)Qe!P-`c9]]9$bVV&pefb9M>jN!?]3?Lc1]lKUcHclY7c?0GOWRUNCwR/oZ<<,<ZI&!1(+kLc4R5=]bKX#&UL(7ZaJ#f^nio=%#`ub;c4KKeoPrP@ww+7oro&b%,C/ED-tp,]kg[7t,$[KDdNxt%=uw:/n(BV]cxf.G=5s780swL`FIJ7;Qo:O3,ILqZm1#TB/d,*I_H;k@ilps+R[J`9EE_7T/c$VLLR@o^Wb,MFBbDSP2kk7WRG(3XxHMO3nv3Qe=%`P>G:f(8UafKMfEE:9O[;:>#)Zto2WY:9OgT!4/?0,4#FVdV*2PtElIB7^.H-O3*38fqPD0ae(tT:=YoKqZ*K4VON)e)htwIugsod(9hpJ0H:7R!96.q[`trU1K[&*O;tOd&wmG]98fw77Gk^2%%uj0$kc(VDE`0+Q:r<aM0MRk:QUH17i+n0MF$BGCc(=0hsjU/MDDpKQW,9X1x@d$ugmY,T-Y;KE(0s3`Go;hklUU)lfrv-L&sQ*:I7Hr:fMt2;V,4o:h?,B!G)Ng7F1,;0LNsdq0]Q1#_aAbL/i%T)W+x29$EPQoQZbalwRkl5Z,=Dr2>a3cuPLh_mJT[-NJ3H^BiEqnOfrf2SA*Lae@debp3uul66*8(CD:*u7=l(q2;::-,g:V<aG&$(fuY+elLMxjRo?U#eM8XiS(bC-P#qg(1<noLK%qntR[*s<*tO3Le$sW%W/pg[U^GtL.w3Rg-JcM!*Vb@;ru(.;clFw2WK^6QB22eP@PYk8^YpmRgsfF43dej[,/WN7t34&fr=(iP@w3c:=[2rcZx+&!0mn3S+AJSkDDlrkw-WvE<3h?#Hnk2(NI<a7wM68kUlcI7u<Daab$x:MD$`WkUL?Y!0l01bP&MGs6GAD(q78W75=Oukxm2*lDZ_&V7rM,sT<nE*[`_x3ndfgjF2)kaChkq_06);UC>o$*uA`]bAsHFb[W3K6h:IO(4fX%7:g:wLcAph2wd38!S2M-LH54D!F().&ds1!,%njMe)![kG#Sb-WMqB^b:_Jh#Sj(sqvvO1COr$9EF3;3r%pfX-bli%>pK7X-J:MO!`LEN0tbVi(/Q3?O.V(kiG8coG>Kp8=#3/9fBR^5Tb*WW4%!adq2,,h>(R!J!a_D-AlwQ@2x-U],^&]hLe12lt]3GMLfDf]rO1b.r-ss1kYaVFK8hWd^3M%(Dx^jRcaIZsqC6=rraHcLk]0kL9$E]Upix-3n9lTE#AK,j*dHok6ECNq8nAK,s`B_rLgHx->T<pr(`]w!MDGBgsfr$T+6Emk!)k@%COV:L!&BW!;H/LgL9YlE-Z`,0,P#jlBWNtBL1xxLtb6EVLeD*B!MqSA.jKuUqJ=$ug%6ujD.8AOb>4*Z2Uo-)U3oclp6W0N!(WOH*KZ.XLJ79mv:An&LcgdLB0/SOJ@j#i!j#j%E#dZ-j.QWPO%qLP-/JdMQrcFh!v!x;)KlZ+bv07dTo$`inavcS(YLWgLc^0@%m8kQ[W_!&f<_B/6`YQ:MD%.B(FB.:bEaB6%_C&F$`[Hg!5on.3p603rcjcI<`uibe8YEu;.aYZs);BddYnPPjoo&#t,Kw7rw&d-X)-.$7s6QRiH#cRU,cMC0LL_?Lc_HXM]G=)qe#8])iO5WA!x_oN`Y`lr+MLV!2B8[LeDZ!;N.8e(mxbO![O4=n-b@ULeDZq&eO!hLs(48!oR-o6/+F`O:s4EH)ciuCaNNZa(]6LiUs<GL_bA(>Ut==s;:!1gfb6J!N^l#7ofM0c]]`]8$!*5/5G,*pi;Vl4F[r[uUNW!ad8J*!qBXl[S!=&Lc^?A=(k;8,(0$r@[#p7foi`&tdA<g9J?&M$qXdRq/L)SMJU^h7bsV310/F=2GD73O)5xdc9YM>8rTOmeLGMd!xYiF2b]!6tNfrm#@VJLg[&,%L=oD&M@qYq+7&%pihpZutUF0r!0l#-m6vrmqm>EU++@WFh2Tl>6Hk(1(l&j$sUGxV#=>bhO:Hr+C7G>Vs[$xg(0;&^VQZE?Ldm<M9$bcd!9=-rV=+3]V)/5KW6$v;H@>RX!1_aLmtuvG43[+n.RJ`^?uS?N!S-v5MF%G][afo]#Rd>AbOdMxsCAPkuZwoc#<0@0abA7CfEpPP+xI`qLJS)AVeKL6MCuE%q<E8)glb*_8$#jqH7T!AsBWafrOjOFpBureB5u@nln[/#;NC<S[V-?1r+x;<!1)=/0HW_Ce%c)P$c9-MadSx(C=l4ZQtq2s[UP>b7r.T(@O<e>NGQF7pjw/9&wmVf&=e$,2G>#(LVYt77b:ZL4q2e0GkYwu!<<D?2^`fR$B[Sil1Hft!*#SBa`aV+:oHF[h2=a1lv<6T!>$&q&#_!O=+R)L6>Mjk47=#^Q&O0J:2Gf]:=Zd_2jsoHdOK)U9[3kC31x/n^4Bj+4:/!S859@`&T<#(!Hf;8B!.9(#mtclMRDu43`#;U`D%<B/3nNEI@Hq@$9Nf*<Vv;)Qjw]F8wv^q)+FSSBq/%Hv9A6C!#87pBnci:Kjo-%dHYKw;QZvt1Ti.ABNg3,smA!Aox>>(LeK$4MH)RRGd7jO(/9Ec2+@^nLeDRKMG@R&/4n?PK8i1&tL]5.!F*SDuk)NL::9];UH^t,Me=/m(7mcaKTgncB+OXBDLih-Bc3,@eF$BNS;e#hVV_kw8MUtlqt6h--J[Tc2!R)Vkq4!;P>Dtv1<c>HIN$tNFaB.s2dPp$b@a,Yv,iQ[!+Y^V-;]G%%FRCaM!ZZBgLwiCg:CmC=>:/f[wK16>[IVZ-I:iWWbGhl2H!-&>&wpO!wgoD**aTtb)D(1au2jCY(^0u3A(3qqJ:C]rrUkA(FihWfD?:L7V*1Salu,Q#(h-]#<A9T=&,R)b?;a[l[BYr(1eZI!!$k7bBSb,W,O:>h:_?f)$GM5#V[#S&+Qn&8$);wsC:F&15uw8J4KQt2o]XSO:SL`lxsB$.TFsG6CQI/I7SlR4hJ-ZsvrGm#t(b/?^,3D:UTj$uCvTjLKABN-tdc2b6<Y[bBcr/Z>>+iO$es2uY6<gbr/Ox!NB_*K^NB,E(&h03`A.)`2W1d7pN>LtTS)?F_57WidMH+P0-(Ll)FZ?BTHTvMD!HTQIc$n!)bmELe1s;29ns>[W1c#!@*9=LJ;b8r4cD=lqhYq!+T+%WU&VcO50fF7f<gh!93p(W`CnHb>+$UcY00EB<Hi`!+_alL4Xx>!%#!/=FC4hbGd.%$!mxd+lP8I-`t_h#9VH6/sklwBY,dD=1>xBO$gXchf^h=*ZP6MW?MNcjE&_!GAf_aL=Op3n@+/[@F2i`#K.E.qf4PnLuo]$b%cml%s$J8!+ujT#^Qp7b$]j<L9Z`3O:iRws-T+4alavp!)O9+flA?&).RZE]&LMtUggQZTB6lnBN2pU$S_J%4>B0D%f)+!!fV)dMDKA/O&oX*S<oi(!+ZpYqsqJxZH1C)6rj1O:pf34O-pxvLe,qFA:BA?UeEIjd[u,`$w!:LgcBbx+%UJ!G8Im&4$rs8Bu]Oh-A2A#E#QGdO<csvtL]D5/_2`-#;LVq2FN-oj]qn<IEhhbiF#d/3Gj1x$+NIhu`o4_6;3$vhj>](LQ&;C3DbIKkIDpQEjrP5#.[[iplaljaO4<+W?ZvknOHXVKu;fCFNg:vNE%6=Dx!V:7ZAm99@a]#G#MYcg_807?QOQ/$(mf((fh_=5w6)KB(nKV3nKKj!1ES8%ll:>b(86*0wK`oa2_S2Lc=&Y`pdOqgw.Fe7b4=K::7wEu72dfL1a9uq:P<I(&4McbjS@Eh4=bp.Vj%3!ap76<wjp16<p*d/dVqW!)xLH+r3[A7oc[E3IlbV^bOrglR-bhf_*1l#d0]83SrZbWm6Ys$84UosDBn*1JEBo-(GTsO4c.u&FY<uQ-FeGc>(<ZG=2V%e%oKw4$rr`90Rs#s[AFVnBv`+R7%An$hVSQ%6wsU$rJ2]f^5M*rpx02B>*#B1EVMkB6`e,<`]b&$hI/,WW+#K_qFJn/;J6I!JA]sh7J@s5_i!6s?]qVue%iH]@``i!EQ_6/m7r0E#><l;_++F&_8N5!pk=8i9G_HFu*R3Fr9HNLcGYe#OG;[LCbAg.H(Q,E(;0Ctjq@.!=]C3/1U9an7f@#;`f_B::8.()7VlH+l8t7lY`m5!plpS#[ee1(P+rW7oo!-dV&UIlZ&p4v&C5(-HL=9!AOsw8.Fgi8&M2w-;X-%0GF^]!.vY94<IE-6>ZjVnSk0m,c,ji7b8k(9%24H<fkOt>+(7-,hogPQHwN26>D$BO=mLxp/s,/O5W&+VU+ihQ;MN,u.(`lbSOeWL=i)Ou@vo7!FmCU2G=<nC7L8r3))f5QWNdmLe,ZbC0d(hqC5>=RpD[aiq8,AZe1]_`9RQR:mI<IBn_^_b+,X<l,`*_Q@-R&kpB1<BxuDUQVOdEJ,pr-0K^w67Xba?N.Cuv88auW0<GO2MGPwiq6tFu2I:@%41G2_D2eFWB8x+u6Bp*l)2q$F#FToDGo],1X_;:,b2v0/kNmv)LJ7G:usR@km)uBU3j_O%:=#f)-IqT#le!P-MD&LsLe1nkp7A>/Q<Svi:WX1t8jJM/j_)o0O?]=[!%s=cKniESjCoiu;.:scP@/pdL_kM:0r2va%;P(/C:FKW[itKs8qx_LP>FfW0(%kUY=ou$aapY$bCWcEv74`^!*#H?q/0eP->YGp1Q4$iBV]?P=b%f-t^iZFE$3A!kNZi$utD/H$&@u&?rsc^kx:4wv)2l#ABk1;_dpDD(]BjGO>w>@!f9bt?;864u`xFW)@Ypl.hw+uF+6.74Ln.M!+UZZ4E1@pcYIlx[mbk+.Bf+CO3ofg-Hv$3!#E/(k@`0=MCeRs!$@<G_An`0]jsF?fl?,s8(H!Cl[6d72KJnE4jlgvV`fEVv:TuJMEVDP0,<A/SlXg1akk3.Si9bw*eXJaLr<XxbxlFdun_#q$bF-q8O?9$g.wjH!B<$EAwh,x<gDW,;IIN0*k3RsN+KJ6!L#eK`YQOPs-_#:FZY,$(7G;7qfe4:[A#!P#gAu/0up6!n%6WeciQ`8ssn==^u@c&b2W_-!+cPwKiw_C$?HoqcGh%7qfe53+ufj.t[j;v2nqMFlnj;-rFqgbBifHYbWm%S#mU!:+2.:vK5H&Q.u0oL1<C[^aXMp^8sYT$8&Tu>!.)`3l=d$p84*uF9236g!7oZF^&;](g5r&4&[@::2cv8G6Tj/apT^n?!=!e.>f;<+CL4,I<dApIQHi)f(>MKwh2n.]0H_r#OkPRw7cNn#+&maGeoETCQHe>>l?&JxLcBTMAv$^22GC9Qafg:@j[5nPCX)%/k1X&w!<v_tafg[n5v!tW.SQ;!Le<DWKclVsE(LX(tjn(cp=)K,E$)Am8<A:HuqJ&T@l?%tLvCUoE#UpsiJGf5c0d`jTiGeI-SGb1!^vPpeES@*%lw518sX$H9@?r680Qr1M)eFt7xGY]l,>(k-[8$Jc=l+C1oHxgq9Oe7Qsd`sYaK24-hLfViu34j[k2,]Pek]iLeV0`!>4HSLcJ^du0PutWqMtn#=##1b#[_2$c8k]7kQGeab5=ps)EfC:<o^Ql8/f7#?`1D!*+6w!L2u^Ltlq4VZa*t!!57J8W5H/Z(#V%(;0*NiFjG`!+_al=]ODf!@%Z]8(IZa71AKh8U`Y*/=DAk4%m;lbA%RkLI?.asZnJ06;F@]u6$^Wr,&*Yb`K6QA-w51$4mgur/M6S%d[EPsD!Y:ghGL>]*b7_8T9PA0GF1liJBE#-N):9-XI[<W$J<s(K?MsoYn[/!YTbn!j1(v!Z;PpMF.GLkd)PFpjON7n=R^p$bXn]*eh3,m%5kx-Y+qTq@,$@)U0Ex-PUv@)Qe^E#;;U]BbDt$)9k<v(L.:CK#GQe#tl.e:>FQ%O,m/$Y4vL<LeDc[!6nr5chm3DfSO`XFk9%P=#)CF#G6R?uJf72-U,kFLG(Dv#Xb%6smgtk+tv/*&#^E>=/O?wbY>*Q-vOV_#<OK:b!gsepVwL*!+XOSaasQcE!r/9bEa3kI[9wpqn#G&(*+kBVLSm;COfRbVKEla:]bvp<`]bGMW4ePtsSk/eATIN$28wSGR]TfE0Y/@b6a4502359.qN`A!Kjbx%xB#AsecXdfFQ%f*W,mC8Ee4]AP9@nXPLVEk$afO8q/.u[hXJ(Xgj&S$]>Pj)k/%a&CFqjb3F>@%Pp&(l[oJSPA&xQ(YoM&tepPK*97K4#;H.bej3Jcqf9sJKs^fhgS^d5a7[7jL`E[T7bIb$E#K#3i45?Cfff74[nCNZM,<3+P8u3A!!#<)kFI<!P90eq-mRYA,<d,KogOQ?;NQiJlIk:DqtX3:=Y<p@qnc[&VP>u+dRI+w,[B1Mp``==(GGip7SSNd:8Le5;Ut^`(5OY^%q-l.lB`2Db.7*N!)V6on(%+9I>h`Y9DkYgr/8g5O6Q.sb?K_dk]K;Y5t3LNI#K:](DD/>%U*`^/Iiw^/i@$W$qscFDch!9m9[[Lq698skHA=YLeMLXCJ5Arr!t<u(0/7O?>_CmPp0cZ0.^BK3YQ,[qf4PV8wvNBB97vpJ,H0Yv(Pmi,0optlZo+cv1fB/gcFOmYGpkr8:W)65^`/x,*e%(7SHZaR4S&78JN33G/qVtB3d3fB4#<Xaa0<+oSxp<3&L$e7>&Ju!0m2]FU7a2!L-0db$3.X#C0&6LmKkZquUuo2RPK4aY*eSE&=ZBqm&ffK]?E.#au&TYh$^0FhWv6*4l>bl[<rL!.vdd7SHWqGboc;l20rN._m!mL3?w$:RI!:8jw-Fm-8v]$qw^H!$0[Mlc$q&VGArX$1FmIuTJLm!3v7hK#EGDv-N*B=8f_O$F9:@0@ek^2g2Ju-ZbZ<B&0jan)L8r,GA(K0p?B!#7]U,d4(@W$bX<dl/kka,=;sgG>!fx8+UF[3)&v75(Zu<.3&%U$.$/v!L(>]A]3M.sZj-@MAxM<pWA@DmR)JP+70IuF7=Vm+71oCRZX$_cCix<`._Vg<cTAH!B7%C(X3)M+=vAQQDPo^qfRU#qhh+%r9ANbj_]F7O[_2dtDSY_s_Tn+L7XZ;Ln2X20PCJDLeGKPk/[a7nL%u/aK6(F!(p4sd7$UxVW:=euxYl%2ee5?>>Bj`8f*Hv8<>ShBuPF@RB7VfDYuY5(Gd$Ov,Uh-kLcu<)`==!4xrX0b:1w6&#pNT(>1pVb)&tNMA5$rqA5HU;_bNs(/S>,qgs2OL/8swbN`S:u]j!J$n2u<M+nZUO@4b`A5*(C0GD;i*nMbK-mdRJsCh*S2c]0t#bu%8sLCmQGNT#2Le1N7ph+0q!;Z?=o_x$j#e;1&)-0;Gq8NFdq6:LP?;us:$TOm_MF0o67F1-8#&E!aB/<M2aQf*ln=<aR+)]mkL.uTrm#6,nLe(gE.-d-T8XYtb$ouR;)M3Q&)PeNadiAYq1GWL<)V*.gVG5Y<8U_fW5FIBXhwa8;s1)UMkqSBZ9Z,CGNv`+h%3KC9qfYt7-!]B3uK-`sDcf`xg?N>Ttx8Ri$)(1c!L.#fqoTWL!Gb&6ch5F`!L<%qM+f-q)1`eW-f_@;IH(sR=#-[Zr#0Q%-$^/:JF6GX(@2b1->QJ[[8)=+;?%OWA`r?793iK7.l>AhgNa>xQPA@-93]j:!>@G>qT6hG#<;p<kx^hJ:=m&r=(#o@$lNT<l!#epajLX>PMEh<]!X$d7SU[*ISv9al)`j]-<rs*stA3f$hqvsO*uv=7SEk<avG8J.)KBR8HJ>(3$BkLcIpW]qN/-]=[&W)<`a:%MD@GL%s[sq?[Vt#Ep$YTG(ct?%mJeS7tR@C>nVU6L/0V1CKH4Y#;;X0qj]AiJMTW2SlOKuMD!4/OpYuXGD&@d5-+d%i0ptDg#EMhBo)(n#%krxsSTRSCfR&_Lc`rZ!*C.eYY86sXNh@hi^xn/8&h+(>]m9(qJ>U%,0pt]fc4>sDwwG=/39E,sXB)_$u$C6:8@3^flGgl:THnQ!WvO([b-=P9OI<gr*,ErOpZ,JGWH)d(GZi[r=xw9Pc$n0r0<;1+l]vi+kK3s.ETG;-SYcp![>Ykr+)T=&%c6P=5hEp6SKU/S,Y-eqgfkZ,!]Tf-@Ct3r5pN0M-Svd!Rn,[HxPoc=HG$K>=/9`c#4tNB9$u39[1T_-<1.[Ldus&(%J),*Sh5)ZRUIZ$5IqaYH2dwbPh(=-^C<CQ!`Cq/Bmv*=$u-ur#m=jL_kvZS#0D67SHX1!^-SKUVA3`(b@7i2g-@*O.j5,[XHD(97?,rb>kNr9#QJubNbD3!-:3wO>I=r8loMVtxF]Z#@wTf#rw@eBbeTdd-h#TN2w$$q#i4Z:=lK[m?x7WfQFfA08w,co;NT]l$VV8*)#B/X;VH+qtolKb>=#L0(/4eb&@o8Lc8nj0H:6x<*IRV4>n^3-W.63#e91S=[w@5@WXLxFD;sQLI8w&!bGa?:Fw.+BqjRMqI!3#2Z4u_4$rt6)9r`fj5uuc-1J<Bu)Ic7!&,;xbFE+u-Wx7LX!OcAVb6sDM]]alnZ.UtQu4VoXB@6X].s]o0V:PP$>p8G7)%x7AlZv,Q@T$*eg11+1jU]NQ<4tbAlxP96SS4)hf0eqoL4]H2N5NL%R?lj:/G[KYgA4:97>TI8.Fp$V`8m=rA_!dgP^W42ImlE#^`wUfSR1Oq,Er!bBVW%#Z#HGYN5ho<c%sq!tABcOfDehMCpavg?M-8K)6ZLLdsKG!3K.Q)HDAOFxuL5]JBd:_3Up*d@Oqw-b]Iw(<$<p<>b4Bco,L@7NQE[lcq@B7s8wUv4d[Y)nK>-!:p^73`l8Lk]10xOP(UYL_u%#4_<SE7Xw:0#,)FsFbaDAb=SB;_bpqEQB<qr8r-vbV^I#A:>8QpOXaent]=q@RZ7CU<t9,)hhaX<m9S+Um9JbY!(ZdD*Ik`plcIdu*IPZ@@Qb_F9$E)DpNZsXn#6U-:c=wQomm*aMD.;f0J]3*c^c^1L)E711hF.N!XSYT!YY8hAemP(^uF)w!bs&[u+sxpVB$In(>u>KSv&[.!/.F6!Y_7>BAjldDLL.B=VLm;SmG6S*SeiLqJs%v$bX-B*+.bvOY.2P&1oGxB&f(4!^Bm-08P88qm!4#7w!U*uF^oq%*$VP2N/cTH>!)bVH]D3_fPTJ>CD(w8.Fw(8#Xi?>ipCHuBM0Eqk]j@1SP6S^*xbPsCm)2%r5EOjPZRa&oHL&+^7uKv%JJ!#TNB6pil3iDNFk-+?Rs+)x_P5C`4w3c8d(*+C+vlhh(Rd!/!68-VZ?h!FBK^#]:([IZXVhnZ91I3(-&eb>Fh(MCo>7VP5d)7WMn`hipMq=6&AxZ20%G,jlx:0cJKeFnej8cfG9m$2MLsV7dsk$o6UOXnb$_oV(B*qvv&_>c!@#qg)7H7&NId_3r)O?ks#QME`QU-I:k[qoRH@Nct_/sEP37QZAiU8nO]f%+5)J6iAnaqIoS-/B*37k,+Cr6WM:8W,Q#P!a2_`R/2J]Ldx=4=5tEeQV4ijIKKP>FnAO$!*^2bv6TK*sU;bdJ_*oWHanXP%5$n4nSpd3!iRR#<4;n:?I>@G!JKvjbD?^Zi@8Id`/?KD0@oVA>HO3nLWxk`<`jX&3(kA:)JbpXbR3VuKwB<uVci,1F0L0kth@dl%2*-:v8D?bVdB]L%5^fAulfFa[Sad0[S7bscYfG@1EA!M<a]dqL?p:BgMikq<eijCi#sef,1!ti$5DrWtbFgjmoUcMflV@3$wjSkq.>f:pkl`ib4TZt.ZLHdd@r9lL0R94f5bL>nS3cP7VX0ojX7.PG@49Ql0Ne0aI8!6)=N81L_Ppv9cE,&W)R/VNtegP6E-*9Le(Ymv&dRxsD;CNT_rOiVFUaVgw.F5s;a;`gikA6gk(Cm4O<!b!&JMOsSFJp*)LB)35=g^FxQIRuugu<i+-C(8mUe_*L<A*iV]G::UU#6a&l&x(C^9WRg@@HnTUv@8R3LPq=obY.itbiXH$i6]*tO#$Xu.R7dm<`MA-S^q[xVhp]gjj/3mw7?7Rp0#s5;V!95wC^e%2(,?!fV1JKLwN5a#Uqgw%qntHhJf5?9O!>Kjf=kT:dqf4c9oW/>C!Lsj0LeOvTk?ju-d->6OGM*]86JV^h6JXc-MDHg9$o(/3&Q1vWe]B.-bZJ,pmsYEWAo^V.-Yse`^KQ=bhQ%TNrD4lb?c3O_*kFC[!)v_/0QtX(67h.2c^OZi>x,OrSWCV_;Qf@$rFi4Ms>N1K&S2*EVdE5c=Tmiw9a5:T]&O0BG<m8#O$xv.=-*JOL_q$]tam-HqvBN;85rqG#SaCh;oP4s36gLwqg:+[#YTNS+xwlgMCsUH!TcHL9$Cgv!;vxHlZa_6%pq;f-L;k`8o8O),EB6>G7>,c#^:]L!wM;8WYjY3)U7ig:a>X[.T*E@SSaYwALT<9!c@;J$(LSp7/Qa:be->lE$;$HIS,(B.8_[Ju=JWFq`rdA)sx7b#.x-S);I^$.:Njm<oSIS7!d6?8Q@K@-?pl27:Ho<Nk.g0!)xUd!!4Ss=F]l*qCDjsN9nP8E..?!_uQc#!8<E=>h;nDVNa4,4$v>XiIWH^#OAeIqnHZfqJ1eGv*Ar!h97uip[V7As6+kT*xMr)!+[@c<1%MW;vB>NY5Ua@luDVWLHd*9PCNXU7b0x47t+@%8&Jo.!Ad`2.mcFN-;cp_b>F,d7`/VH3aUivqg(ZMLJ5_/r8_G.s=+T86(.C?8B`aBs*3*$J/cHgi9Y8Q7ot!9tG]hJM513)80Lg>VN<?Ukq`7Bkd+kS!-G)?VP?^BHjxRAIj&oDf^nkh>_QJ1LIFcptdfTY^DXF9qW_NZVcOHwKk<S,Lc/V-P?:Ub:=kY5LeGf#$Z>70!^&Rs,wm.--nO16tjp`-=%8sY!aO?S0?u%4#;H)Jo-]b@lKb./p3>(hO26ACB#>si5E]=Md>#6]qQuA8KpKi>-`%#CkVx5,GXhi+,%1OZ^n0)flZDjVab!oHGu]4<12[)#7jtj))8aIB,HW!xKIWLQ!)uIrTMPxv,7`5^#e1:.fnj+7*N]C?-Qf+ZLJ.Y)^xF+(!:pqh*LqQvfBe9Z!P6>9b=RPLb*`;+6>iBJ!+ZV^LMZ,m%ZO7E[qUsF)qIO&[&bWp%r0k!ZAO6f::8LT7EEla9?*.1JDL>)Q:xYc:qj20n5RYLLdlc8%.Q9FC.up:k[7]a)GL4ebStirFe.fk9D$9qSLI@WO$eCElMvu!l<gV5u]IWsGCU4YcY7KE,4e-,WYGT0___Yb*jChO+M8_6MgS?:QK1?mQP;m@d;9%N8m1UQp?1WdO:w4C-VO5;v!9[4!TEe,%tIoeXF4/ReZgTedIl=R-BtGGdUn,!%rh@oFxnOYP@u9Wb]Z>Fg.>vV3RMoO7t3LV3MDP(-@O=>O5U<p8(kQj/oD8O8=_Tg<`SAlb>XqlePV)YBRK`:9!?0S!<C;+.G5DXLMYuK(/+gW(LRom)>s[M`O#CcOUV<R%sM8[FljXt5ZBH>1E6c5JL48[L?21-(6JY:o8)Lfn7t2Bl%#dKD+oo,Fk9XtsGRhRV_tUeBZqNM0MDIoQHMVX%mXA8b,_Nci:9Nla`:u]f#K)lO:ruk$sC_t-V/og#;?G%4q5m>uv_uYiUTJn7Ms@5$cUvULc?GG8;wAE7=Pl6>AR)=U5W$2e*;/_->@YRLc/V,tl*Td:tHhalhc>r(%Q&pGH.Ru>YQ!]d;CeI89_$t%rcdTPjj$:-xMCL(%Phi[msP_6/1:H!)xUK7ob)7c.JklDxownRPdG0dY]kjGijF0GijLbMC^h#-PB,7MqsR>96C;/lI!OWHB4$m!!#=k[ghvG0@$@waxrsV@ZA[YLC3sMK8kUl3DKT:K0xKr!Rv?cb-+!Pb&?J0K+.m0-Op9WMC^:p!<W9aO=$i4),v8O%M+KdsA6<V40>xZA#7*ULgbXq0C2vU=KO2u>>Hxi#$<9&!ZrpNs`*KGA@/1pKen/DFdCv=N(bQ3!=ID3,(uOhbh?sIlZI>?N-m(,78P;7J;rV(qr@n-1s&KJfhni)%RdOOaM<+;1psSi?;Y*gbB&s5Le.%5(:PX.b]ROma`-T>E!/W4ugZvIB3Lw9s(tJ.[9B>;8QTB=2GAdfu,B-m!!QxkGi=n0;:$@5AU])mL/`N>[ms9CnI,fe7Y#3kGHd0^2aG9j!+QSn.qN)NY3I*4q/-[8@xZX;n8ToHZ.N&<Wo[TSPCPmk!$U:wT993I-J^uHDO<1$>MPnd[p@nj!1_QGlJ$&CsD`J56;N-VI^av=gDHK7ZVR3N!7U<S$j4v2),9b)sFSC0&v9T/<J`74p[M([J6R!+g)YLpYw2^mG>p*t$(Dw.<?;.*Qx&7>=&vj74f+kK$w`gPB`sZ:HbcCBKUo*74A:Dj5&>/3e&fV.0;Ra$IS!%:h0EN,t[shQ)j=ml?OR2(O<e6SbM6Y<&poF4bx@=M!YY:?_?h1VnWCgN46->RIUd8a1/oS7fsbpm9>%1Ah7k423)BwA$ra-Kg1bi(GIY@n4/7UeZV:P&$T4M.2jQBs#LeZ$Aa&/(T@$#2!+UI=!:r<pchSt;q0`BOW]GLEVf)N)<s#d>N?/0IZcM3cDn;%P!*busNf%K>n!G_9^I<VAuvpRjO#Cpn7U.AX,BZi2jX9!nMCv9EH7%GpQ,Tc,qp:[P#vhfl!9=.$AF>_G!eo$kLdsY$?tb2/E!g/n]O0Vj$ZP4$P<WVM_WHTXQ`(rnagu4;)x!uNesq2n[rIhm!0l%R1o!8RPH9k^?RS$h2[l>q0hf+igbQlPax=bl!6-qBsW6CZ,[J5KkA`*Wl1L`p7b8jn*3(vS#4Iq`.t`1w<rN.kIC&$WWR?ak3u:.X!0kuge60>@qQ!<TFk9x3+(K6D3nDTtcfN6#%WNcr#96Fi-d5w10GM?,kxm6(I:?jM$op:P%qKF@mW<L]sZuJMO#3aq8lc+8LduFJ^p*DrG+xJ<QS)ZX(tV#.[%9=KsZsb<%BvCKi>,977tv^lLE+/u,1!bb0<qWp`4eHBMY^:a!)qW11f+X[>O0@w9$D?/nq)*)!Zvt0pd>$J7HgLp7b:IhhcM4E]b;ftc/C];2`Gf,)Ni1n&@@sYms8[58lfBu9#QsKCm:VeN6Y1%$b4u0Xc:6YDFie.lK0v^q.U&4EZR2^E&FA7)+)iUuf=iP-Yi-2v:F-ulC&ec#fRxgsRm#cLWp=?mQekrqfQNWu;KYS]O##G`<vfR-WJ7i.&1wP@T=8&6AoqW)N082Lm*<)q^[(d:NH^.DDM7vDxue3f5X[r@q8EtfPK+IOR(=6l!`ek2Iv-s4$rsP3)%988<UvpioW9@49#CGPe<7T!+Qwq!%mM+.m)2)QuI$jbUCJri:7e*LODWQgRRjK/%2cOc]5G2Vfn49%_THMDJU-dLAg)P)0@<6$5.w+2U)Ii!+(kx)iPo<4V<L(g3NuK<uJewDJ?tt,Ru3S!S-?I=q4Bx,V6L3q]0!Yle1oI!LBGSLdSCp!S.(D(Q/JF`p4jITZ?YOuYcGasnk;J0H=!$VJQsM8]4I9IeMeIn8PNJl:g0;#I#ms:3-DwgP7r`5THI9((N0o&OCpJQ>Am,o4v?6-BKZ[gZi;wv7!m1-U-]&PYL;r5YMT4#GfE]awks49T4QsYKdMV+e)f6upDTC9M59_`fgh`#k/83+f-mN7wCiU;hk6m(`#ewh!@U]qJCYa)Gm!)(a]2j://OERuRHB%sV9D<l4B>MGE-NR,p,(G7ES9$bDnqXMc1qPt58Ld]u)xC5`V=(2`Q9Ig>ugF5?HBLI9mm<KLs=E1T?=L.Z[-sWfYN$omknoJtdS$+GQWDxZY-cbF>QF+4e63F+sJ8Gqm)VtOJK/7=>l:Xx0%:=Yqtuu>#N7n5j1@pP<jB2q0!!krp^$,V`13oGO5g<+3LrfPPV_dXug<hI4lTj&)f#6^_&LqG$S<YgfL!SMomv9;wnE&t`k)F4?ihJ.Lv!7V$P(?$h$t:JI7t0C]=HK/Ww!+T+E=A0ks(2#Hj(5)u]8Q<_cM3A$%8PDG9-rl$U_21&&!QN0nAPsT<7u$-c%Y)7$!+fgDL<Tb5-H:neH^X+H!0m]SRvLD-bB4#g!>J%:KUb<g#`5$><u)n4/n^sP7u&msMD)e#r@E_w,WqaB#V6E$2GAaAm;3(+OeRQ1+T+i^EaEjXkOkNF36g;OC9]@T?OShhSh71obA!KYg#D.`/3Ep=!!!$o#rOM$$;[qT:[]CJl]MfVD_YXw*F_lHLJ77Io1cb>PEaoLaeqpp2RXIV!aTCY$vl@08Ecb&,(VUT7uFVmBBx_YN,_`x`+e-A9q]XK2L_Onj0t]EqIktYhpDd(koZ[S!(R9>c`YcBVL^u[c[82Q)@Zt$MCova$IWM2/oQp3avHv5J=9/UM?a#SkTl_p,MxAV.onV&t9kq1(<p]tr>_Y*B+G0dbrR8(ab!6wL.kkFLf_5mWZ23C#nPl!4>PcPdV7m[T[3lw!HgkQM@Kr2$]OiGIs-0AMD!%;NPF*!t11c^#K46eL<^9iaJB%)LcocXJ#_NV[Yv@Pe>&sO2]o`SB#KpX!!QVw/&JQ6!>PJmm4iiq!uwYG;HX!=noaxR31)R,LHT9Z(&;Tl-rj,pJPF5o4&kg)$bFc$Ik3*?O9nULG!/ND.U?5/v,]4G!)sND3g[rp(Ti(P5,:;bGY9pBbA2h40(.]>G^mX<IiO-r-hg+c!/+#m.+M9l(NVCv=%T-(=)<INSsNoB3hd[W;3k)q.pl@i@vS?fUmf^N./t:=A1eor,0V[nG$r#5:nNwbG6QvQ6])]]17]]U@Xakt/rM*W%Hu`:(@q*^Lg?^<J^CJf.oj8_!.;6YbQoM2haUNgdF*A4W(c3<[ti,IE!N.ip,:0SsE95EVO.I7G=gUsMCshOgM?EH8f(;f!0DHj8PDvp];]f?2HeA95-vl^/d@l*/dL>b!fD3f^u34S2xwKsQs;5D/hKkCMXo?8_+-UjH^CCmlipX:U[.eh(CG_csGh^Gkv^wZ<hY$I$gtHc$P8EV$PilG=<%LFSIJwc*fY>k!)s]SL<ACj#qkv<(@H_Fa^FB0.K8RJ6a6!;M4jeo)`=:xl)FIT7ofS/$w)^_%&mOarNB30diP<ja6>XDqbFVC4C#<LR$OXlIEXNaLMXwU7>$X^C6F&1saL)[dAgLUt!a0.uFx9j!-7x9,c-b9#oMo2!5_ThG0TS!KTK/Z#o`V>#?1Z,#R81D[iVr=0$C+9*f8:qSWS%)8Ne-gmxE/)!e8<]UFU#4qIoH.M:DV^LeV4u^t2;4qLA8;Gnqnve=[#!g^5Ws@s(nb$QP]AVKMZO(JHx2$r7Cx8!QSFA52j+!uuQB$bFQprm>9BLc`Ula]L[XLhkLJ*B0_):X5Nq8.DlGQIcZ_ldQ->7prDQ8*_A;*]=U+:-^;!>9!MW^?pvr%X-P>k?XD?2X]1oMfn>>B0X5#oQ8*;kd-x.8lc+?MECsEjRJ)*alHEJlwv7w!!VJ-[lgpX=O=FSgk73b!)r!I(9mG+lB1dIV*7/wn4/.%mhQ&q&.eX9[eYp@O=xFcoPl*&+r92x<ji08MCr`m(o&<_MJ3.P(Etg)!9s`Z%m^/o!>K``mC],i41swZ:X/Hw:cGXX%.]>J/5vqome4T1L_pVP#J&6qO?5ci!*:^Gaxwqj3)LLW3ds1VO:n.A!:9.DH-cG*P>DCT)8`7ZMDA2p!XWt/d2C[8%JMBt!+WbDJMdgH7n2E,b(ed`IFX<eb`k@rmH];6@W`(pVj;ct%lnt?suUc:2^Lf94$rrnR1(^dV]+*c$V^nq*ZR`aLdv39E#dL)ic8Vqt=/.nDx2okBc!`Wr#H+bGA.[FQfS8B@wxNMM,<46-6Lcg4b^Y$-7oems`$<_uhW&En:Ch6nS:Q#!P-0qq^AN%=HFN?dVsg8-E?#$6e(`3id&,%1^6_m$R.ESIi2>>$SI(,3hpN_%o!]T(K!^e=*8Of$b;sU%)YI#m%naqO4epYL=BWNnp0`MlA/O>(6-.womJ-3mO4%x021?Zb=aQY/Bp>2lxShi#>t7.#>j4<-Pi:R_>g@d2*(0eg*Cw&!;6`fIQ&UV%lj]gb8QUC%<rkdid9;;/@F5Bqom`wBO#LsUkVB[]3CO08.Fw^7luFC!&KOmbw?&P!)o..B2LHiXgbw%F46*EXg]</;7#>Xr!r]8,L,rN2Z=&#%0hFFA5quK_,H0#D^)ds;r:-5Y!07x<PEXF$SPL2l/(ZF?.A`[;/ZwjLdutc*gu+V*]Sx3Q+J>OKtg&Clo]l5,i1`IuYae<!UhNN%O)1Dqj?)hch5E_:3_cN/PUelKsh!j!*$VYB.i!*&7@Vh#]Ip[#ed/gg#1dUht>,R!X[XT(68g4;BTB$q<*b[keR?LKbXNG$cW[CsEQw^.Jt7BQr9Ssch!`)+$L$D%[)SCqIb>5sDw)_uR0j#fq[Z$g.Cvi$[Cd^9:)5%e2jSJl]K3P;-%gNaq<wakj5Cn-*g`hq@7+1NUcu3L[G/=FFvJA7S;R,Lc7?6u6gX7<4JT-J/_JZOBl]Nm$%s)m=D]KkJn[cl)T7Y2OKE+Nwu-B;7-CUqH0VcqJfl3txM#tPn!jRLdu.cZOK?mW,)e!$ZM&)L>:%+[LAnEFNvis(F<Uj%036*(Bc9OqNfYSNZd3f-&4m@s=i2Y2t_vY2jt4T-&$r&^!u5pg3ePhLc8Ev8wx],W#-;]-%iA#-(+4r9o35xn7+q;3ZK6O@XxNK-$6DOH`14_39WDU*6UC*&KuruC..!]<d_!88Pm(0.R?=(.R+JO!!$:<4%5kG#N:#/_C_/xMfM$+,:lc%@^hpu!<T.nA_06qAPE.B8D+,N#_`?[#2WRoL-9*)gMYigr6Pd*Le(T:#B%OTg.vfuL);(X=-2A]T6[Y78)B,VLCEI/L7f`HL.m8atf(0.fOgk>YLt$j#bu%H#ilbsdHPk([i]xA8-Spppw;V2#27jro&C!m0H@pXl#S[6aoLv<aoR3Kqf1]A0xYsMOvtn0LGwLtZG9rm#<(oO?!tb*TMls!=)cGhv:/Z]cw:?2P@-]+!!RBb!!LJWOeWGJO]B(*0I99OHjtGDOja-+uabnjHk!#3?CLB$_fBC1L_g(YnjDJ&O-w5)e?KKVA/$SsPIv]+tCc$R=1oVR#Co&Tf4cHkaAcRx:=YU?5!(T0!7kQ2!Rm7KLdrC7k5m$i(BG;@&2G7Rv:18*$*Xim2GB:t-DBu#3U+Bx9$UJjB9>mGkANevG_^+g)N>lueZB=d!TZ5N7mCqN3%*R6=9JX4@N+xTKWEC$sEDW.P?8CN7i**,46AkMG*lVV3LxOQq0%1.t@pT+;kcB(41f%?o#WrtlYrQ9!HjVN&Mf=rOpc6g-OpKULc`0+LeE?XqRlqMl`sK!.Nofm%_Bn9f)`-g7,A%xLjGWG!qBHnI66tH%@k]K2HD>i%#Tx[fp__p_`R,*Ro-fw4&;QQ9.XSEan+(AUfjrw[gFG%n)V<GE_BpqRNBZ//1VO=L])_I.Yeo_foo*#rpxY7=,Sjg5.Lb?3=f[S4GH/V!<s$sKvlZ<EEsQD7omp!bG`U[M9]^1bIU$$qJ;34/PxE;!]W&A&kaV>l*`n94.2cu)b+SR8Ov4_kKMA4*6o$VakmVOqhg2T!98<:!7sR3ab_n.8lCpYC23h<a`69TE#PrliUWvv2`wY`(rh$&q>5:PP<;9Ca`Ab.flP?8MCa7Aag2FYag7is*o.pFajkGg<e]kjBkW!fG#7b()cbXKv0FgaVbK+,!PI&xNtg*LLdlcFpox.Nm)NY`L-R`FP<?`]G(`L$;r9*^OAGu`bA;xT?37lX`?lk<l6aw@+aJ,gAZ*,qp3`NMbOdDe074p%dOK)Ir%Y2^!)qDe$F<x$020Gp/P-[m44;54(JU/&AlWj+js%lFAlwE-7E>`gB#Kq6OunOE=]PvPkjR9QP?<??L_iv)pomNPb(8a?bNslIiWwM^L/8$x*$fb`!)teV!^,:8S7`?`bb>uBLdlk@;BLKb7kI<P;74Md-e<fs[3>S>+a7)5`TgIR7GT]J]S,v9_Oe#dh*LuW2e#`_LloN+4A2iKt$v3xuch<Q&%:rU(Npx#Frcr-)JEPQBJ)YcQHxJr(q!ln6rn^9Qq!DDT0%#=(0-!K-N$9sM@:PJ):9).u*q#`HlN-A0oFMbSQ-@#85KGDslBUb*DfWIGl3)/%_b-Ul$u/>_o9#R!S,]oSwVCfVQDtSqY=?3!1)>@924040?j,(b0Dnc8ZG#cs!vG]];j6!(`#vc[=drO4%<];bd(hFd)[q$5S!/UPn_Y%lm<b?>#NDLDx=(8bk&A0[(e<Z%`SkJ!Kw<].tx58c!t<7#Y31vBRq/Q2ZH$tqR1F^<Dem1!:=BcP@u6Vb`]:x:AeXj@t,]q9$EGpab+7TVORas7tdskr)fj7s`Pka47!eL!6mv^!ZD?VB*+jG41otGWbH4mlZo60txEb*MbQ1])H8vVb]&&j8;cg9#kwg/aExaXR/g+8!)s_jLB3lA#Qe5j@#tm^MF.[2%D>RGl@e_A8&T(X]7j=*8&Ug/$h^%9oeIc;lTTx1!>Y$M8(g`%&wXc;i>$/H(K)EJO:<Lp,!t8rm2qa<)GD!e!:I=;7(,C>b`[XUbC+ON-B8.D]8?&g-;6<B%rs+>-O_Dn!w0s=qK[!S.Kb*!t*PkvfupWWgF.n6!;!!$!(dBf,]7Qo9MkA6%pAluSWl2MqgibUdtwig-RSbnE!qQilsK+^s_S(n$si`W!CV[bLeH+/`p@4gV_g!u%3MnV(Aa=tj.D+e6EM<L3Q0l@c3em/0(=nqc3T,.c3sgMNmIdYLh:]Jnfog14%:vd-R%Oos(8+cuu9]=u>l$s!#(ccpj9`i#;Efpb3W`I#;JWc=&,W07iH1u4$rrS-rp0HQ;QAZ&..^<Ehp@i0kd(#Gw1josb&(-qsm4U4<uXj+AXc-Gnl7V-i&.=u&)W`lw@&<%q$P$ntGMulNjQ@;TwO9LAsZ`(Tu%T-vTAq!apgr;h?4(!0me6OMsE)@tj,5=%iqT!V8[P#V=g3lkn6U2i>IB7q?_k*6[Sn&kcf;1J7XO-Pcnxlgb&A,akdQ9$E2G9/R9*r2N6^fs8^p7Z^)fL_cl]!8gudqNJ1O4a,,^l(J82Fia0E)SQfxVck93Lc^V1%f1RrO:PkeO:S(G)]0nd2i7W[ce5j&B<Qo[DHow0!0m`fSA7t2duvp9Jw@$atF7mnMI[IEVUU8m#Xg-%s*Y]r13M#+gj/K;?t=957SF@u)Ve/YL`<Ato>pa^b=]IG(0?#4!)uB;b?(*knEnGdsHD2.MCb9b7SNSbajbg$4<4_!6ePu+l*m?[#X[<^@,0qurpx^g$F*(E48[qcJTl+/AIJ3./p4C2McfsjZCCCxbhZWO!=?W0pd+;fP=vCHLc4Z2c2>WpG#Y1nBt()&aq>,0s)ft%qu9bg%PU2MLe#-n8m5WPGf1Un%4>=;L1j?tbc,+-cH+&:B<e1Oq-ULE4:2*LpsF(4(X9uR-X6t-::8Ak;M*27^TTPu0rGEC(:b[t(JJn)[S-^p7<&Lea`J9=!Dg/rn9nMmi(B^t-S5JW!<be(6</V&-;fLCkn[9aZuE[w!tA9jr?otm%6/aWP?8eYlWZ+],:X27AA$aB&Y>%2q.S<!t%W,sv8lB+ueKkYuXSh.!@J+u4T+xe8joB;%PEM$t%VIG3n[M&B@Zc4nE!E4L3<M8mtu]k+iS*4LeD*BPDD-O!s;S88OMCv,)SY?bovhV-^Fb2)t-0iTIi.PVG#wu5?a%1[WZ,+b*(m>LJ5_L/Q<J@lYiWEg5VCh%&tEH(KlhUGZHSG<Giic!#V.X!!Gi:(k]TCCR@tkIRhU,+^5BL%Ac!E7orF(!(>C#3(68pf4a8hq3kj:kUD5Z*nal]O<tw5gP,noL_tIW4,dGZqx&,j#X==5Lcn-9t_rrA5YQcMCD6YZLdmn.KqdMD<b>gB#Ig5&GJb:*Kw9jb!+T32:tHj;#$.Q`O?ONHOM!5Y(:1lK+u*HIs)NjH8(*n^Sn/EL!Tc-_RGww5Lc8_3=4nx`L_f4=;H+41pwRiu&#VQ_-<Lp8lCcl^e*7,93xB0eE!1i^7l;@fue<vD8MUlqKuI;;(U=hS4`?vE7:oft+H.qFMCfjE0H.fq)UI@#&wmC)b3WbE:(@9v:5b=W+,hfR-@t$<W2q#41#n;V%rR(cv)((RkAbK-ft/*.VFR>,!^+-^$=:[7dB(0KqQYbel/>&0g.n]>8q(JUX%539LMZMP8,w1C=E8qv7Vk#G)En%)8&x]97p&aQqJtY+^1cUtf^m.JHZgC=LeU`a&rqX+,)`$9;N3@[GdV#d-&*#GtjcVS!1acopj-T1&ik9X&90l!$?1ADn8-3&v-14mLnUD8LeS)^MK8j)Li#[H!Z!xV%m4%uP8^kILMZL/^FV3%MwgI=AVj(uK0wE&%&bV%j:+U?Q#](:8Q^D+E.Z[PVma0%lr3CAg*o&Tf;OC-.i3+pl15v+(F+MT7WanI;x7viVG(DXj*V@8!_dWrgp1MG!=SI429[23!!#e3!XZv<U28L`GCB=WR#jf9n%!ElmuRxB7vVw[&ped:(q!RJ!)o*v*gVRP-D8.e!AbNI.h,mwLWp>xV[>Q@qJl*4%05rQMVimnfxD^RqABN&!*%2fB-gp.JI_gNoxB>jbP&4#kxJY#bcl>Le=4Dx-3v/]bAUt)#W>po%.HY?f^nim/k/=5MCh4=-;[L-`LH6h0G#Q(<exKV-%m&AuDRntNK$[0*$q8Tt]#kQ!UBSJ7]UqO::8`nh,Gt]E#mDPiHLRxJp(N/MD%RGjH<fBS^uQ8E=Xq18(lc%#;@,?Pj3bDfJp`PhP<iFon+R#;a=kb2K07%$041e7bKx!sZkn>G(0L;qVg!9hpWS@#3%x#!>FoM!>E$jbw*Om3gS[Eq[IP(3gUctLBIQ2`2W2%45UUkuPEHvq=f,Q!aw]Aq<E4=IK_!%E&GTws<i=+$nkxh&JFlHSjHeTr9?i9tF_g2::9[wP<TON;r27K,@U4il<%sJp#4!V=#3Uc@u=XW(e3OY5Nh$Uflr#FU6uxQ3!Rgf4&VdkXkxH)3r)9<R;KELiW@]]:=gK<T$U?iNqJg9:=Zdp-_^i<d:hOfSDob[Q#lxoEF(EAMWZ<L+,j/w;r4oE9a5j59a6fbMDEu>qf8Of#I-ILAMuDQLduh>#&*s-@qZc!7qo)ll=V8!!,u;X9Cuq>`cN0w-BF.09x_4r#&hAj!kpXC5>8pkLcbXI_u&W]qmqX(Y3i3e(7Tnr;I32`%u8nUb-[N]Ssff4nEbu3LeUwH7l]cLMD/L+[_,upht=vqP@.JKLc^^Nmp6g>%?QLl^fi(<c)x_w$]%%4!+X!2PAhN%8&SwfdB,8>:US^SoVoxN8PG+^9wLPF)N55H3T3fD(<vGL$duQl&(52uSML;t(/QcosM@^_*hDN=`+gC4_=fi;Cxogg)I.gF*UWrJAGo<7#jAR[+(&U_+[J4@!&J9xPX`4]O$eEdO:w4>GYoUVSQ4(Xo;7o>!9obsFx_`oLX+n`<vkjoKA<;,%8VT`8qq,x0G9@K#DNMu>h:,x!!##`!Rhm^!0^&q/26:h.l6&SO%c3%3i(_DLfIfTmAwcT:=kUF/lnIY$W2<*S6ZPu-!rRBg:e`)qA>%Gi]hC-O--YR!,c]g5CZ,v4-(BY-XM8B>JMIGaUL<i-@A8Yq[&.3m;1>_lr>oB%Stc9Le*+h4$vpNY5lf9#!Mu5!qc)f-Lad`%sceN$d/YOGAP,CsmT+02P)X,8Tj1MO<R*Q$o2(C(L-t3O@BMRO@W(A!!%^E$fx1fCt5H1Hi7<-_vF(JKT.FLdx*Nga5s3hJ5k[CflvR9CLCiH*UM%::=n2-^&^9M47Q@.?CV.vuZV#3cx%Rb:Y!6p9$h[;/!4$AqtKxv<k?+RMCg8KAl_da&21;<f5.oIBig4Ee^Cgd!D[v5)d$)jMECtZS(s@YoYq<ms/0If!RfQ1HuB$IDx)x>A.9N9Nn6ca#BMEl&T?w.fZ6h778k^M&V!=g!Spihs(Otv(=2,WLeHXg[71+gO?q@j!#O;trk<6Z4$sD^At:(M*f?#=iZ+@(Q<GH#2c`/fO0OM1Le1u)`rjS/#1[4c*!s0T.b>vI0K%p:LcfKmjqK*90L14b!<v=/-^sQlt;r94He;5!X@YW+3Jv1S`L4hV:Q`dK0L!mw)GLOmMF$O1,(cGRm9]8BkNY`FL5nTfb!op^!!.rK2`Ql:#(N`SL1HNegnG0)*c:s,T)fr]rFvQ)LXvZ5mf^IsLcp4pd<MZ!)-,lCiGJpxuD7OXkxv.K2GF2vL`$@-YDIhVsZ22h;*#w&s)CI!8NK0W]>(>&&wZ9<4j&lZqM:FN2XE;,R6O%cO81oJbfc)K3)n8dhJK/9j:Le=RjQHNk/[co!+T0aRj[]r-w]Wo[T*>IO;&S*s4B_j8loO(l=hDpP=vCZLeE*Mqk<4_ccm)q7)+2h8KupDjmL:a2@PoGIGKJmv5Q2&qK0^:lZa_6%Xr0H!FqH*dnLBwqgRome:ck`txq5PLJ<G(jSH^7dX`&Bb5JAr<8mc.;]Y/Aaf!o)-/pMUqJd6fk@p%e&wmJTBFWw6L_tL>P*:-7(/.Qg6>(jF#Ht$9b=DjdeLX9I!0ak,]2:Nb!+QjXW(b@P<c8%ii96_g3(db$sM[NN7txnk$OUldjBE(P&jD@mn3xj*p9b$J!>0SE9OL):LL0LSg2`APBR587R9&unr.D0Lq1Gk7.9(kA:UD=tfi8/iL*$6OL<IrI<t8.0#O7c]]Pr?D&o%@f:=[XbO.#bBZN1V@BS,/OX0iYiBM9DQ5uk/5+BhLb.=),d5^!25*Gul)$F+Hxt3;#xL`-(Mt]$=/4YbpOux>b.b^7eJ,)R=S4IX[!(4FvL9t,;%$O4Eqswvx!>Y!/oaX=2AN<qlV$K_!L=&sj)e*L_Y8epaF[]b&eE92Z#AnRZXLdlciRK,#cSwAHU.XWLFLe([Pttoe@fm9WR/#8xo/#9<fkxj0A!aqK>.P)1=kA:G$5SRE_!^XnJ$.8(bG[)5o_QgYKVWIvR4$rr]C#Zbr!X#+rL`@o5&4`t)*c]6,*lVKQr_b#ttA170kgZ,FR`F@,qls5g<OKvIlv=rafR/Tp7I0v3&%?K*4(%V6A:;IH:Xsv*^4;m&.oi*m(>0Ck4$tYScY=xkq/-fr;(XY?P4a=[%#JP)a`?KHZ>jhSLe(d@tq7fbl*(-9!A,Yr#BD@NbNZxEa[;h&.oj7m!!IWo7s[Hv&2irB<`]a)V9@VcN`RsO!/,x688@0i%CA<&0-s@-lZh]=eWpwCK29uOPurvS=&(vWHVFM54/ME/6;36jtjpfQ)MjHq-<([l-gI?c7SJP@a;Ch3tNSOl(0M`qt%_wq!FZ-`!@/*N/ff-qq;lew89<VbC_iLk#Z.PC]x?lSlY+l:3n:XZcbCnomuelL4)g.(*.?:5%OIga*PTB1MCswe-VZxm1>xpKHL`>SDjf7oH#Ynt-BO*QLdujD%.SajQgoQ(_eHd;!$x(nbs5kw@SB5RMJv2gVW@k=[f>ZogpV(P(URXYE!_>Zun5grBt`GP6*Po[L_osCsn710Dx6QH%q;%tW4Of?q/[!Zcu]5/7nnOg%WFuI4*`08qA=pZLcihBD`V:*/Q?&fG_+6XMDKK^sjGs8l>6bLL9)2LpZdp0=;Fgh$WPBse$ANvY?kJPijsurQ<Ne#-u>n&P?8fjCDSkC[%Ad0H&*U07!q/8hIiIsa.u%D;M)pKVS=+&b%_W&!?K8_9$Ds@o66!nQ>&1A2jS<.8Q;P#!DViH$ZMOAYtNh#scDVKnl4j[![E#F&$c!e)6[FO4>Zlb0C/f@HI>WLFxmDq5vgJ8$4j3&(&;qIqJSg93Fj<Ri-OQ;L3qa_7UC[?,P8p/r>?(Fs>kv,P@-HUkxOFWth0m5gqb1?++j^69l?43_(-33L/Q<K_6?=Fq=TZX$Z5nGG0gAQ$3GUAtDJ=wr%=M8.:mnqfq7n2(/9EsSWl+*SBOWJjan$bE(B%nU)X-ie>f%&4R<$;(G*Fk(G&;e#@nP=bUbBA9QFL1CVRYqZ#fo&!+U[5+gI-XdwMwDBr.Pc9X-v+L*Bu(8el^x-;NA(tYbXOL2`QwqQUOb@Z2jR(i!+DC69wUM.+,)iiYh4s:ON>L`B5^g<@Z[l2&X;k:#T+)*WG;E&B/^LF2vIv%<Ct&:p4k^1;?n!YKZJc^_MY:/([_eo0eq=+`n!O=GpK86d3n0L%D32RO?p4$rs63Xiu?9o!erBHTNObbf@U&+?*i<kaV9cQA4.2B)ZZ@=>ufO;EIpr#Fv`$C#%huZdlNE!)jbu##:Z=dA+JK+(;hdKupjnsE.g$k%h0W)E2nVne8f/WkG17t+6jMECw3Ep#sYsZttiLdv-[2e?r6+7KBDggiH!!Z*)L#=,tPam.t;1hZ$YLc2m>#XAZ1:/!W$(ff:f!B4ah/F8Np!LEak!>Ki)L`>EXje`DLL0#X79sw9A!Rhdf$34<xH;/vb(>cS)!-3;jTic_[!S[I%f0R94!=;TXk+&!dfP+cb%3NA@lRA+l#I@^!qI*o/!=CgtolVSLh=Om#Y.Vuh-U!7:p/n:`eW!906%hl1[ZF%7qg^Fv-=]nG$bX/NFm2&sOGNu/O=!QQC%0a.C<d9PlI[P*p(#;(L3#kNMPrp6!+U]q)JA8K-HJ`afuPEE+CnZc+Pxw$=e&:v!+QUw5[P?lW-o^/[`%*k%WJOt#FRZl7p@9NU+n*v-58+Oe;=/5dZOkbv7D)M,B5SE7s92=LE.Fm+[3m_!#Vo5LdewOpiZ6j;5*uhtq[TQE!ak<tZvV:&Fi9T`,NV@f^^M3L2e3_DLG&IO</tVqr`[t2:^x,!toYt%0e*O4O!#3QORJ6-+t`+L`%GhB)Vo$2ueh;%6tmM$1V9&dc,H2eTf+l!)lG)!)jx$ld>*5%MCO9-;9M_^wK!KCC$_[Bw8dNJp3w:nr?1b]hF2w924hrW2,)B$kTLc<h8p>!>FC:b-@tZO4=Bs2GE$j<G<G!86$38IYieG#JsFrUku$X!)v!j3KXI)c7b=`tW3Gp#FT)5(QbMCLcB=mrtccSac5Nm(lN,%@<=vnPCOY,PDD-Od!@Kc(L<Kq!&K^F!6jhv!4EXet39M3),/IA!X,pF)?u_s0H,hALc/`/LC]v0?W7!s9HH]4@![W,iw9O-7g8*7!YY9SE1nSBMG1G^/VF<*H3=5%LdqJl.>B_N!42hpl&ieMjZ%Y9$bDm5+,aj,!2OL6cBH]OO$enSnKXpZ[*8VKtwn=pLc66--awtB%u@&*7SVpjd!JA`3,X__%sdtsM2+$7!>Fs`PDC45cwCCt!Y_+RLcnem#s5]03mNF&$86i,4A10,kd&hUchm5O7b:*R!!jskLeGo00O.AB!XTTelMdxYML@!`#-XQ_!>WR4q4@m82W*>ZK#E8&BHv4,fBC5A%oml9(vE)9%*vs>(em!)v#?O/lPJYe.wh=/7bO$fX_vOD!;V+m#HvB#!!&Q5-;4oV=1Y9<Ldv,Xb%UK!.*w7lRF)Ol3u)-0`[8uUlw/CgG)^GCJL1o:8r#DhG*D^(SBO:Rmf:g11K;aT0#V7.nS7JNFk/7gs0x3L*oVpIHQG3Efln`UpiGLH9H5r2`qr_kFbp9&LeSsqAQ1V+q2(v5q2PP5KF;[q[Y.?_)!cZTdBW-B@@&94P=.gQ(O9HDsX8f,!*4bf%&t:)03vgU.I.nV7l>HfLcYQkLcEAx-S`;w!L!,v4^+p7HVBNnO?_TN#I=8e&wZ>SpWAdf7V=!];U!3>(CqN!buppj4kEP#`8GZ[Lcb0G!:A-f#=X1nDGV)8IS8%BsIE*r/Q$*pn#&!`MH0PIr%jK3WKZqWoFP%.8(IgO!7Th%7u(ST3b?<3^bR`Av311UI+]Y@q.cYum$qS:&,tbW#=(D5ujrdGEF)Q?]#nH3uaxi,53QL$:0kvSs`7^X6;3$v]pngg;(]GcGu0`r8*5D<VX?nhT[#Ui-tf^7l(!ERg8)?@&/MILAmEYkm3M<3LduH7FK0qT(H2=Q`N[pkl2-C?,m>58LeFepUg:U:hgU=#4A5.Csm8cM&%N@qQRec`sDJ1uL/ai:[=%DcLck/0b%_]9VdZpZ!)sZ-l9%pY!?K;Gnj/ro;18O.NS5k0,qHMs1:[wMgtn>#!6>2eRZ_KP]P2R-d.Nxs<ml@hfk?XO#TWa@LpYuj(0tVs!*.ppS.MAN0iaO:8+.at+9;KXEF$aMDYmV#AP@exqYCtY!#-R#P4K2FUJ*4chrhhTeQ[b_s3fDC.rcxh=!E7,/H9P)!9vQNdXu9fh.^HwDidrOQMCP1P<R^>Mtv_0saj:6=p<hM!&Q3J.$RRpPuVte%,.SwUxbsvk7pu$Vxg/5YY&39aRFLr!:E?$PP^d?=xkkv[/Iq?q^1BJro.J4Ks4pS$K9va,*dZr!*Tt*;kAc)iFpX!NrJheLOB/+MW$v910nXYuRTd5jA4AD!5&6ks*rG<:.xn?0l>CaKEiN6jn2d`dD7qQk>ljRX0W[7!%%Uw&41)$TM48C!3M)o<9O?I7rGMou00lLs4lkCdlkhT!/N>eA:!k-jCocTqjqNW@^KMf@0E:rZQ*hdMP1YY!DZ?w!7IkZ_L&SYlY-:m+s<#Ib^AKbNZ1^[]?f;#%eomO..%p5!5#F0c=#r/!!#^QPrea[P!iYIUG;fsnL%GfUH;Cd>I.od!#OdW)iY^=1JGj$$2e=1Z##-<LdI:$o/^MPmxvc)]0i$;!344ZS/OrB:JBEc_W[KR6(]-kTGQeOMgMk$fVI^Q:<CCa!.*SejbCj<A5!h*s,2m]2mdr.4Q]=dF>$E5CeIi[@_0,P!0hu4Q1euh/54!w^b1xa2YR>r`c;br^IShU$oqrhOa5j_!!+;dO`,)_L];EZ!(WU]=V][Q%PT#rFGxA_F/8n_egqc`u<oSZTkFULOCfv>!!^62k1!h$TM/UkSwH<>sfCM$W:Fk1fp7;9+B![qX!#>P2q4WN!#V(A!#V(A!#V(27SH):otZoj$?ql6BE^aFS_r$mIXEl2P!veEtxJZv&jr?ohO0&5d;#4M,s^7AO01NR57KpB+:fQI!=4FR+^SP9!)f7?78,qL3JOEsCg&huVh-<t!aA]N!)*qg!>c#xH!N@Mv$,5g!=53mce.[U%_49Zip@>nJ6=U8!K7M%!<g:vo)10[>>,#t!=)JT*D?WTB2Pv`cgTsi:vIXW5j<QLC)a]72@&PFv-!4@3t,t_Bix8%<65<>>>Wwl!:m9t_CEDxol=_9>KQ$IPPlL6q,,tl<4Pi/XwuLDA4?Wf!$DH2$FwScED0p-21&%`Hc&3mH#WpAG.;*f1q:j<27up-!(xhp3f/sC2Fr>8&[#KE!)aJL!)aJL2,#5<78,qL2kuB)aMsrJNd<5d)&@>^0%X&o1lIPhrTL6UHW;K^dtAJ5!!,dS82t.wAA8-LF(6r.p>:+QJ8W`9$iLb+rFl`b%([$)sj,us&%5$3oIZ[Ca:6@fF>?._!2&OJ;UN=4-;6)`9tt<a:5/ba0jJW@d#1kEn`w&7DcUD7!2S#hD#9F7,>?!8KRj@bW%F_;Kx*u`>tGm&D0bl!<)?7s!:,JI2EfZt=xkin4jtKfne:)+4Un=Q-3jtC1qE3!$@NSB!!@j.rK?9iPuY$up($#b3Q1wxp4Ci`c,n0urwQ%!jp8i`!*p9f`mlNOcY/lTX?//fJ:$AhWi11QPB:8;`b4C!S1>a!!6=b58b4kN4xu,D@9r4:M^)S1@/8vLH6Sl`86!X!EG^E<!>)Co%Kn[1G>,5*(p2q6f&f<&)DJ>:5kQt(%WO8!.(#<Y!&+PQg3:_*YY9/+de,n:*2jlndAQjLlE#0Wg%hi!t8Vw)!.m35SstNcluF7gLDCT6ARPTdLVd2:Y!x7vTH>H![nkPx!)p)3E0l(d@o^47!%QQtMX_^^nR5cOR+]QE]jTC3f[BV&!+#*8/r]^Ma(Zo+m42XvD3=o*#>2DLGIhRR<aq%q1=`_&!5$UWeNGA#TM1(rd8,4(8Zj&F-AsqL>F&%.H?D,d$g*Eu!2$?Pq,lkNIoXI>.T$-%VTg,9bte6O^`.(bSfgnPoX<=u!.mXG%nu#!gM&QTQ27c&%Tx/8DSpMM,>KIf6EP_I7ltmv!7w<^Xpp8M2cYkKEh^k&niGkWOm3YNur*Ypkk&G5WDXUt!&5+*8vF1x)c_UD::59uem@G%[JZ0Nj=Y-StnjrnNG_o%!!AQqB#8:Ns(QAdZ.>1u2-Kvr;P.wM5B6w4*h&XVCCT0(!:wReM<G=ia(Zr:-`Dki;D]BV_9!wFBJ<hu0!F<[BP]oV!!1]P4!:WqCJ8J4&XQEDW>GX^HAN)i^`9EMj_RbkE(.1d!=Ys1=-M.Sf4a4hv.=%&gDlr@aKVX0F2GhvZ$E/xp:5&/!3m4flBD+<>>2g$Xe7q*BW(ql5(CB@e`<`)5#R0j(Shaw!)vBlL-#jr!>CT3)^f**6EC0s<W:H#_L>q!8$_LUv-T,c!(-HT!(/102GO70+A=L4>>-aI!(4Hq2J3!IDP7%g3D;.v!(5<32G[=V2Qw1=#;<08!(-qm!(/722VHq@!(5mC2YKhJ2SB*J$SST#!(3IL!(1,h2J<)Jb$S2kK1nw>!(.Fq2ZWp9YtfYM_J#>4!(1/i2YKkK2`Y5iX@u=m!(3HC!(4Ns2H9b7IS;H6CJ6F=!(2=(-VQ4@>>-`c!(5B52K/YR)#&`qq.R0rhbsMa4$r@3R7p=m!(2G72W=_pYiK/8jCltB!(/=42YPL#2^;[RRS5DP!(3GZ!(4k%2b$.v7SGN>9M@.s!(/C62R3=?Yqg[1u=_P,!(40i2YI>Y2V.reBM:,j!(3G!!(5E62WOkr-rm>vN`D.n!(-ud2Td!WYethm:.wA`!(31L2YOR`2JN5L85(`$!(3Gj!(.i%2P:%-t@c6NMcGhl!(3wd2Kp.YYg-Tx%54ds!(2oD2YNcH2Q?c7drH-m!(3I(!(3LU2`c;jr+NLGGu^qo!(0KU2YwK3YcV8VXxUOL!(6%H2Q!cC2_/6ZX`hk;2YqEW2a1SnhIt=g!(5R:!(3OV2a(Mm1/&DW>>-at!(1a!2aC`p*2*@j%POpT!(0QW2^!Iu2QHi8[S/CK!(3DR!(09O2XCF#KiO14>>-cJ!(1>n2IdaEc+Sgn:J<K4!(5&,2NLkA2JW;M1JBM$!(1Tu!(1d#2Zk%;eS)A1hIt;h!(0TX2c*l*txPk(!(2//2MV9j=A1FPVcAfb!(3FS2PIMT>>-bF!(2c@2Z<^6NM-?0Q:swE!(4-h2_i[02c3r+`FvZP!(4c!!(4Zw2M1wf78,DC>>-c$!(0?Q2MD-hMP1#-6;0)%!(3.K2Rvhl2No,v)GDj<!(3!G!(0^[2PL2/qf3Cp>>-bT!(/hB2I-<?R$XM;ic5`P!(.Ot2L;GEl=eT?!(1g$2Zt,<Y^9a#I7v?e!(5H72PR#O2]BJp!(5gA2`$h22]?$I2cYs.!(.8l!(-la2Qn+<Ox[Ra>>-bj!(6/K2S9#I$SHfZ!#V(A!#V(A!#V(A!#`+2&ig-A&ig-A&ig-A&ig0A!#V(A!#V(A!#V(A!#V(Auu>S2&ig-A&ig-A&ig-A(.xXA!#V(A!#V(A!#V(A!#`+2&ig-A&ig-A&ig-A&ig0A!#V(A!#V(A!#V(A!#V(Auu>S2&ig-A&ig-A&ig-A(.xXA!#V(A!#V(A!#V(A!#`+2&ig-A&ig-A&ig-A&ig0A!#V(A!#V(A!#V(A!#V(Auu>S2&ig-A&ig-A&ig-A(.xXA!#V(A!#V(A!#V(A!#`+2&ig-A&ig-A&ig-A&ig/F!#V(A!#6>$!uw#[!(3Fc!(-xe2Lc_b>Rc]V!(.=n2L5@]GYBh]>>-bJ!(62L2I?HA4.vY3AP=h?!(/C62O$3F2_AB]Gu^q]!(35M!(6/K2GO70#rs?d>>-`r!(.Uv2R3=?Yc;%SmV%wn!(0ZZ2`]682M1wf?VE1C!(.eO!(1/i2[TPBic5bMb7cTv2YR3/mrB*l!(3GQ!(6)I2GbC2%lkx`)GDjN!(/hB2^)OPYbYWMg1[n8!(3qb2YPU&2S%nG]4fV)!(3GJ!(4q(2R<C@Y=qYRkxIIp!(0-K2_8<[Yd[uaX@u?A!(-][2YIul2KSrVIS;HT!(3H,!(2xG2[&2=fl@f#ED/)&!(5302Tm)XYgw0*SlLkJ!(4^x2YK_G2_]T`HrZ6e!(3H_!(4?n2PU80t$G-M(/-E>!(06N2ar(uYZCh_,>9fB!(1,h2YObe2_/6ZB1u!X!(3IR!(.:m2Kp.YK1nw%ND)$n!(3OV2aLfqY_6A-G>&_X!(3RW2YQB=2JaANAlXpT!(3IO!(.1j2MM3i<(oxLgLww>!(3na2]!iFYd.V[n7^3n!(0HT2YQvN2IQTC78,D)!(3Hm!(0a]2`G)g6VK3;9i[8e!(/[>2[g]DYcrJYp1Ujn!(1Ms2YNYE2[^VCj(PjN!(3HH!(3wd2_%0YC.q>cZ:mvE!(.o(2Td!WYh*6+UJ*BX!(5<32YMH!2VJ.hO$`7^!(3HD!(3k`2[pcE?;*&VnS!<`!(0vd2YwK3Ys2T>.oiY=!(3[Z2YP3r2NIjrc=kUn!(3IP!(.Ls2JjGOBiU5bX$Y6C!(-YZ2H9b7Y]*so1JBLM!(2iB2YO@Y2]vIO9M@/e!(3GC!(4b!2O4?!k@i92IoVQX!(2//2Vf@kYl.qQluEev!(/b@2YP-p2Otj*r+NJU!(3Ff!(/=42PqJ3pLquB02+(M!(2D62V7xfYiK/8OA$@d!(2Y=2YO$P2b.4w&21)x!(3G7!(0&I2_oabJlRn$MG,`p!(3.K2c<x,Y]4!p.SMP9!(3e^2aA^[2P&p+s/8=XaJ`N77LMHw7LMHw7LMHw7LMHwv%-9baJ`KwaJ`KwaJ`Kwa`/Q77LMHw7LMHw7LMHw7LT6baJ`KwaJ`KwaJ`KwaJ`N77LMHw7LMHw7LMHw7LMHwv%-9baJ`KwaJ`KwaJ`KwaJZuw7LMHw7LMHw7LK5f!6Q`U%(SS2bxVCp5l=aw2,XFB8.5moEZm0#WjaW[K&p-+!/2FM](S79cuM+ShG(`,V:ux,;bQRGp!eA(sfw3H$W<wZ!&,NCUN@5fPuXh&U=U.gTmhA[>E-WFAi5*/@Qk6dRDUH7!/D:5XqA<lu=b4G;Is(mp`xpwG5AIl7NHDN9S8`-2bpE&!054MX-N>[WD#Zm;KLAw52-)F3G2R:ji*JZ:OJCe1F:n,!)lJQ#%??F=$k`n#IqE/`fgD4(>/h`J_hZ%=R97[-BPMP!27S/bghjo1JF4/WO3@a5dl#s&_q75DFOM-MJ?rI[82%h!=h,,?;%vF-VPBS2M#k6ntc>XfWi[;_JMCCSdQkE&nCbX!9:PG4=b%(c=rAV%e=4b&S?EDg;==b(b8p`PPW=V[8(<&!7DWV=tR%>QV7f1q8,tbp5u&AAk5*d>mIN%j3i3/g9CE+!7O:9-1Z_#@8,vq67&(@[o?aOM26Bi]FP%OYeWVkp3V4X!0vZnDoEwERoOd2Lc0.;<5S_%uu:]3Ys!mn9Phm2M`fu$!!.5icSb%vHVE:-]4?S7d]DMCFr$NYS[B%5$7.R4D9(uM!/RLk7LxEiT1oUq8+GuX^0dTt9LNBc68cH?1U1rTo?bb$!$_GG2pvs@B2!0L5mK=(D.sxs8bgOTMvDtFSxGilY-B-K!4pr=f!pkFM+k];n/KK9dArvd)2O39?;ACAru1Qrrhs,L!/>SUpJt@t6VNx5/4]QJK7<oQ0mje9fr@hB!O;QX8NbE%!)g=06mTe4uuBIQ<^v`lCcGfTX;%kXOw:U&bXZ5wJ8vqO!6qH$_,(ml%PVThU]xGaOb@)YmG^cgg$n0+)+cB@u>-oE!3NV_WFt%#RoSgd<0wWOa,v(QK)f)5]l=ud_J(npP]O^N!2VFv@Ak0*6VKBX)x<@E02V_gQQc#nurF]44w*Hk1o`m@!#tD+7OI_VRoU*o&>Z4-CXjGN]Ref5ST)]S2w:6u_u40V!:e;hb8T1V02*($P-J%w/lH(;Wsic`jf`!GnuI2u@4K@[!1rIr%3u@Hk$NMIv-0w57CaEF<WdfZkE$r:GV.!V^]qx*!0W`8,?n0=cuPs5`SN^.)=[`BWsQR@ogK5`8RRh&sJUQ]!5`$KPWI=0/PJ:M?$:NB<W)rNqK5]9_?f?o>1VrLgSJ?8!,6RX5Bha+`+[eHbnVcRIh!i>u6uLpA$`uJjpvZY$4)37!<.*-EMwwEPuYlH&YDXMh>a2!F=SU&H:^]mueXa@H?rxI!*LZVd4-Z,K1s[YP,hZ`g:s?L_+A[^@N2:M<d%&s^H,]U!/Y2]KnW;Ig1^SCS3N#US$SiV:L8,/YFt?Ja9(Fl/vZ+9!.%Zx.s5Tb!>F<$OrU:H9Z7#+qnf,Z+XCW%a^J2n(ZB!K!-&QGS[wve!v%&v*itt%=KMSl*K/C/*mnMKOs`qP630@Q!,BW_1ag0[B1w.1S8j8Pk![8.@(&`Q**i!uYIB@*=M_7;!&$,m?1VDC^1dW-0#v&6tZZ_r=]37[b#pg--FAa.Ia/Yf!5)cx5QY4;X$YG?9]I(CG<GrwH+x_*Q@7Xp<9PAwQ<hB(!)*=BW]&b1t],?o`h=l%m:i:P&t`=S!%+ZQUa?(],x&o6!+NO:ts_!#SP2MS-.Q_D.Wlb,V=9VTfd..&@IfF:JEC@c!%tDn0l5ETF]G#;RfK%9,@(=#.ORB2TF<DU#UM9Ip[iWK!8c4qLK%*[X]<IO:it^%m<ODF:RWa6b$(,Q?B&3W.Baio!4TlkOul)[r+N]U]T`3C0w&E-LWgYLjrE+MY$JT*NF]vG!%?TlmZ+```c>%6CD5or:=T?<PLxd?LYb=]SUTq4qFDh^!9/[^X5&22.85jhA>=?V5:#>,,d5kPljw4n0>3Dhi:T2F!;06N_*(h`92,<#-$/&LQ9PAdjZS]dn;a`@hc)i@hwF/m!:^//oS@R8b$Tm#ES42sr5FB:,R*0``O=2%b.0j2dA*e#!&+Jkd66-qK1t)Mu<b8u/SP4C8t<%*No69q@CA-Ks9lrn!<[Hk_&0o(r+S3@kZ.29&pN(D#iT!Y`,-J$Q+fwSa?NQX!4tuDhR,^Bl=iaefH*09,sG[8.R9RK!KVHx=F]Ea.F`+u!$VmE=mDPKVcGUSTdlK:J(F]-+uC;8?=e]O55jsMsBcNB!0S9it?Shg+%&X3V3?W74RW;Pa)rneIZbl<U:D/T%t8Dd!8;Egt)rlrt$MI#oNFHr^9NAL<l/hU>14EpQb!-DWl187!3On6#7s0qb$X._m<U#]?`$1]1YFB+)ic=t@sN(o0O,6K!,a6<N%_=nVcGlRn*RJe#b0Q.3b%/a1DK.Y&/wiHuL:Of!2>/`J$Uc-78/UJP7QuMM+[jKb([iNFJ_Ei@X?*1mGKd$!!WB2ESNUu5>6YItWaUkQxGE);6C<UiU.0a?G;%jRd)Ov!3b9=Z^fuvjCrmd?^@;Img.w6e:7]I=;2p_]ncneCQdX9!6H[YPv($Prc.cBA(bXFF:SAXE1Dov8?GgptHxZgRoF==!!peJ1bPQNG>.J&a$UW8(ta4BKVb,(/B5M05*,&6]FDd)!/aCske]fC.89fD]6J%WWa%qL?H([b<iCO=<fA_s-xr+k!5nfBLUElWKiO6f$QQim&kht[BkrDUZRDlX(<HMdV0wj^!,fXVOq8Uj.8787ndOfR2+IYOS&5<9YM,1D?ql(H)]r`^!;Zm0k5BlQ8PGMSU)-Lr3h0Q=,O#h;)K20MAdE=*_6#/A!0>3g:-k2Cuu>SqGv<Q!>vr$*UoA>@U4q9bYS2m]V#Z^)!7p6@P?BZR(JJ(qm*Ig63=d,ABY@!,q`<I+s1kXS.Eu.)!1$>!_^d&V.op/^1ed%FGVpKnUAIgKRY>geI2q*EWIj6Y!>1rBcNj4:T1jGaPwt&kR2H!!@KT]qR5#X(l`d<tcSY*2!4Rp^7vRJpF$m>wI*Kv#)+O[j[#6W%a`G^#;t<%Hn3r4M!<7+Eeo^a2WD)Bg0slTWW!Ga`mO46C-2]vlp7uxn<!t)d!9/&O0t.V4=$o8f*8c81hiw1Gg&BG^%jS9DN>q-rfwFhN!(qvn-7mC9WCxeNk#xq4VD/*7fr?FT/$JGZQ1E16+(-75!<l@NnrP>pO]GZeJ^5<bR4A9rX``F+14_sZ1I2[de`Z8[!&PsnBpP=?K1rDMBi9o70NfCf%eKI/eJv@4$%jx^*Bu4Z!&eUE,Y24k1JAnG,8$VWGO5D,8+DmqNM#;U3^&2&!TGl5!8GQhD/UcJ+%$<rLU5N1*$:o6s]PR=,k8B7Y,T%K<s*vY!7v4Tm2(gueoHpY5T;d*0IHkXW?)FQnVoLsCE^i^Zl05Z!,s%>i1HRa[7qR5AOkKg2I->MUh/nw7.1.[ZPi+IgEb&&!+4=>VD]C^<D4U]T1=Eodp1tQtR8s?>-qr+Pf;@it;_5d!1@l*MqZi3fP&w2-4+9IX`.X8uWB$O@R2`PD36a`uHrw+!#a#+POKD;.84s+(%).qGw_R#_gFIdu2c2=IUfIg,T+YF!.<wZ(L_g2*DERgW<33Ja;pu40kIAcV]<9<7_UA+t@oX7!;olK=+6x>,><Jsc4E5Y?Q/vRZk,rG49x;X[%J.Oo<TF*!:a&Am)_AqHVC$+VKDma5]h@@]e&u.g0[AYF8B4i64lSF!+9oA#XQX26VLXSMh*oIAe8=jZN@pEh)F[.epZq;L0-/2!7qVu!NIrHJP><mS6NODd,TiY]N;n;PpJhhCSE:5XIrVc!3$*pU*$RJ&20@^k!P-Q:ss_(J$x(>pHtgGDaY>^qZ+HA!&:[+9s/ebmV%/eFQo?V`!XQNs$vu<V+0pW>8AC_Zg=o9!9<(#3N(UbGu]RL:AFoPU`b#@[O2UoU%)H+m6gQ$6T[QZ!<U3imZFXK]P,])80Q7%(_C%h0WiEWVrIiKV^UQG*8g&/!9pcS28rf478,DDOs`.$>_ZU4n7q*n]vvjP2SoZf8+A=b!6CP2s_Xv7=]Rwt]1chq+X[:*?tExloA4^x1B#w52sqj=!/qklisms402,J>TYCT-1OT9W^xElAmCi?b-Nb1fU6$5U!(7[u`f%!VGudlYP09*]^&B?bYB&NGX@l^[eBol`ZCmA8!7,Aa>Fd<G02*.&&[J/].*DW`>r$:a9qDugv+@L#;%gc1!*(HWtn,79*DG2?U6@2K?&u]QG^PaqPmVV&2AUAG7MYFI!7Lj>kd&T;;cW*mUkFb0Zp]9!D0/S%sQ]VNT4u$`AUSjk!5vrO2xxDdrc5&vO2Wdqnd=HC5P7DGsv<CjrgJK6>j]OL!3/+*I=-NT)caL#idI8eB_!N:A5ZMZoB%w[c/]rgDEQA/!+5:wKKarA7odS/,f4Xm;tOF+h*N)K$kIjR)T649*;X)@!%_CF)>@UE9i^09N$9r71[uI(fiweZV+IRh1$)TCiphB4!3l`0oUE`2t$Fa!FB@Z(^xj^NsxoC6]3]lQXtSllcD4ft!)!M3T@u%/b];6x@&;)lm-gYAZFGI.p@g[;1m[j`WAc?!!-YDb0mKg`(JNeVA6FK2!p*J#RHa7KHe=KO2:LnMl46^q!,,25-*C&wTiL?T(%RW]P/..j#D)av&^4hP+ETRc8^-5h!.[;nARCG>(JIeB]TbRPD/B8rrHn%80%mu9N6s/Uk[F.`!5.f?2gY0H=]MwFAAa;3!;H3u9!KbshmhJt8wH^^)IrnP!#7emk2B_8X$YNk[*e<#$Q=B;-+.o4mlD#TDN*cBS:`p)!.441O&r@en7b#W:Fh?Y,7+B&^FnO5MX.0DfMNT0J`kef!1woaShAF9sCm1t()=57E)?W`UUWi+u8r!SSr&KPT;3:u!;=OHNJYYX;cW3hCB!.5!=fe)Ng@brR+X8wDq[wdGqrpA!1/iO)/xg8&ijp5.&p<TodJnY+Qtw21P:NggL`TlHRv6t!;Zv?/PgY]%PTpQ67ZXUk@KAH$dT4-Hm^c#Qp4@:_ju36!$O7cO;VG(V+gsVDY&*xnGf3,B.h#RXxn`Tc:/50?##sC!6On=k*Z%XF$eD5?GSbe5cxKOfUvvT&dW3;**$#x(_kL6!3xXN=2^YfV+h%vCMAxXRI_GUtX+2!n6+^XAE]$TR^VEf!6V!5r3?D578-$H*S1jBS$Jb+:/GYt(Y6<(7cD_F;=/ma!&FTLaePnUk@m3HtmH]+sEB:S-[;n-ZrnZ)FE<#igkfll!;-hH1C!Dd`cBTW;80V/fp:_Fhv#]Q[m4Fo$G+qh3I)K!!3Rj8kqFv(5>9YWss/w#7dtcohvRf^;f&NFW,Nn*&tph]!!CrIC3Z9(+A?mFq!YCv$h;uC+)1#OrS[JZfnTFl4i9R6!4HgJO]&&:#;?lakv(I#h6M`vm-cWEeVIH<@<m[(1*1<!!9_Bci;Lm)!v$Zx((vRK3i69$e2MdfAPrfuLX0;Xn9L:#!2)C3IGj*AjCl`C/W?ERq1+16_qXi@d*b^X7B-CGc<1nO!%F]-bOwG)l=iD#-nNkQ.2DrXgL&G54aD<C[@QNN5&+#M!.N0S(DIj6oP$LU_9gwX#g(hgfCkIO*RLWeP=6(bCS$gd!4O/0DJsAXgM$<F9jS-G-0lR:[k]BgFnR4RuO`dBV@%)R!.*#b0]EPZ&22EfH2FjesB()kKh9Y4hWE^&!?$oEc]9V]!1,i[tHmH.r+TIxVU`X9HHZAH!LSeJqN[<R<`1+ma@&gM!#InS/4122MG-UKIt)_UMT>g4i_O0%`$h*V^eW8$ORQl&!<Nt_A69O8UfI:<W`JvMGbf_-mAQR];+Z:A>=3P.*>H[@!0CuMn%MbmX]@I#hHR:,Yd.W4j2=-_T)#d;En[k#rFjsT!.D8UcQJQQe7jTKp4H.)^bc#QcL4]57K6u&6WUq-@sJ#!!7ebfPoEjGeoBevY1s#k9$b2TQ0IC4I58Q@qZ`+I%>3XL!/1VI113#RDG2W)%m[(&FoPgiT?QY]^JRv=d8.],GPq5p!2GOvHJn,E+xuQbGu]3A"

def _dec85(s):
    m = {c: i for i, c in enumerate(_A85)}
    pad = (-len(s)) % 5
    s += _A85[-1] * pad
    out = bytearray()
    for i in range(0, len(s), 5):
        v = (((m[s[i]] * 85 + m[s[i+1]]) * 85 + m[s[i+2]]) * 85 + m[s[i+3]]) * 85 + m[s[i+4]]
        out.extend(((v >> 24) & 255, (v >> 16) & 255, (v >> 8) & 255, v & 255))
    return bytes(out[:33677])

def _unlz(comp, out_len):
    out = bytearray()
    p, n = 0, len(comp)
    while p < n and len(out) < out_len:
        fl = comp[p]; p += 1
        for bit in range(8):
            if p >= n or len(out) >= out_len: break
            if (fl >> bit) & 1:
                tok = (comp[p] << 8) | comp[p + 1]; p += 2
                st = len(out) - ((tok >> 4) + 1)
                for k in range((tok & 15) + 3):
                    out.append(out[st + k])
            else:
                out.append(comp[p]); p += 1
    return bytes(out)

def _init_aes():
    def gm(a, b):
        r = 0
        for _ in range(8):
            if b & 1: r ^= a
            a = ((a << 1) ^ 0x11b) if (a & 0x80) else (a << 1)
            b >>= 1
        return r
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = exp[i + 255] = x
        log[x] = i
        x = gm(x, 3)
    aff_tbl = [((y ^ ((y<<1)|(y>>7)) ^ ((y<<2)|(y>>6)) ^ ((y<<3)|(y>>5)) ^ ((y<<4)|(y>>4)) ^ 0x63) & 255) for y in range(256)]
    aff_inv = [0] * 256
    for i, v in enumerate(aff_tbl): aff_inv[v] = i
    sbox = [0] * 256
    isbox = [0] * 256
    for i in range(256):
        inv = 0 if i == 0 else exp[255 - log[i]]
        s = aff_tbl[inv]
        sbox[i] = s
        isbox[s] = i
    imc0 = [((gm(14, x) << 24) | (gm(9, x) << 16) | (gm(13, x) << 8) | gm(11, x)) for x in range(256)]
    ror = lambda w, n: ((w >> n) | (w << (32 - n))) & 0xffffffff
    imc = [imc0, [ror(w, 8) for w in imc0], [ror(w, 16) for w in imc0], [ror(w, 24) for w in imc0]]
    td0 = [((gm(14, isbox[x]) << 24) | (gm(9, isbox[x]) << 16) | (gm(13, isbox[x]) << 8) | gm(11, isbox[x])) for x in range(256)]
    td = [td0, [ror(w, 8) for w in td0], [ror(w, 16) for w in td0], [ror(w, 24) for w in td0]]
    return sbox, isbox, aff_tbl, aff_inv, imc, td, gm

_SBOX, _ISBOX, _AFF, _AFF_INV, _IMC, _TD, _GM = _init_aes()

def _aes_dec_block(blk, rk):
    s = list(blk)
    for i in range(16): s[i] ^= rk[160 + i]
    for r in range(9, -1, -1):
        s = [
            _ISBOX[s[0]], _ISBOX[s[13]], _ISBOX[s[10]], _ISBOX[s[7]],
            _ISBOX[s[4]], _ISBOX[s[1]], _ISBOX[s[14]], _ISBOX[s[11]],
            _ISBOX[s[8]], _ISBOX[s[5]], _ISBOX[s[2]], _ISBOX[s[15]],
            _ISBOX[s[12]], _ISBOX[s[9]], _ISBOX[s[6]], _ISBOX[s[3]],
        ]
        off = r * 16
        for i in range(16): s[i] ^= rk[off + i]
        if r > 0:
            for c in range(0, 16, 4):
                a, b, d, e = s[c], s[c+1], s[c+2], s[c+3]
                s[c]   = _GM(14,a) ^ _GM(11,b) ^ _GM(13,d) ^ _GM(9,e)
                s[c+1] = _GM(9,a)  ^ _GM(14,b) ^ _GM(11,d) ^ _GM(13,e)
                s[c+2] = _GM(13,a) ^ _GM(9,b)  ^ _GM(14,d) ^ _GM(11,e)
                s[c+3] = _GM(11,a) ^ _GM(13,b) ^ _GM(9,d)  ^ _GM(14,e)
    return bytes(s)

def _aes_key_exp(key):
    rk = list(key)
    rc = 1
    for _ in range(10):
        t = [_SBOX[rk[-3]] ^ rc, _SBOX[rk[-2]], _SBOX[rk[-1]], _SBOX[rk[-4]]]
        rc = ((rc << 1) ^ 0x11b) if (rc & 0x80) else (rc << 1)
        for _ in range(4):
            t = [rk[-16 + k] ^ t[k] for k in range(4)]
            rk.extend(t)
    return rk

def _aes_cbc_dec(data, key, iv):
    rk = _aes_key_exp(key)
    out = bytearray(len(data))
    prev = iv
    for off in range(0, len(data), 16):
        blk = data[off:off+16]
        dec = _aes_dec_block(blk, rk)
        for i in range(16): out[off+i] = dec[i] ^ prev[i]
        prev = blk
    return bytes(out)

def _make_lut(basis):
    lut = [0] * 256
    for x in range(256):
        v = 0
        for j in range(8):
            if (x >> (7 - j)) & 1: v ^= basis[j]
        lut[x] = v
    inv = [0] * 256
    for x, y in enumerate(lut): inv[y] = x
    return lut, inv

def _u32_map(lut, w):
    return lut[w & 255] | (lut[(w >> 8) & 255] << 8) | (lut[(w >> 16) & 255] << 16) | (lut[(w >> 24) & 255] << 24)

def _load_consts():
    full = _unlz(_dec85(_BLOB), 44221)
    mt = full[:32768] + bytes.fromhex("69f42189")
    rb = full[32768:]
    p = 0
    m448 = rb[p:p+448]; p += 448
    b67 = rb[p:p+67]; p += 67
    b880 = rb[p:p+880]; p += 880
    b38 = rb[p:p+38]; p += 38
    rem34 = rb[p:p+640]; p += 640
    rem46 = struct.unpack('<2233I', rb[p:p+8932]); p += 8932
    m4d = rb[p:p+448]
    m608 = bytes(
        mt[(0x41096a14 + ((i + 0xf788001d) & 0xffffffff) + 0xd76f32c4) & 0x7fff]
        ^ mt[(0x41096a14 + ((i + 0xf788001d) & 0xffffffff) + 0xd76f32c6) & 0x7fff]
        ^ ((-0x5b * ((i + 0xf788001d) & 0xffffffff)) & 255) ^ 0x61
        for i in range(448)
    )
    m34 = bytes(
        ((0x97 + 61 * i) & 255)
        ^ mt[(((0x148446c3 + i) & 0xffffffff) + 0x54e6dfb9 - 2) & 0x7fff]
        ^ mt[(((0x148446c3 + i) & 0xffffffff) + 0x54e6dfb9) & 0x7fff] ^ 0x30 ^ 0x53
        for i in range(3464)
    )
    uf = struct.unpack_from
    m46 = [
        (((0x6897e99c + 1670023252 * i) & 0xffffffff)
         ^ uf('<I', mt, (((0xddd9cdc4 + 4 * i) & 0xffffffff) + 0x3e2e3e67) & 0x7fff)[0]
         ^ uf('<I', mt, (((0xddd9cdc4 + 4 * i) & 0xffffffff) + 0x3e2e3e69) & 0x7fff)[0]
         ^ 1785929950 ^ 0x70bdf553) & 0xffffffff
        for i in range(11705)
    ]
    s46, mod46 = 6627, 11705
    inv46 = pow(s46, -1, mod46)
    cov46 = set()
    for st in (1355,4576,3775,3420,7539,10182,0,666,6370,6960,8375,1046,
               5201,2707,4944,4488,10895,8976,5412,456,789,3089,6580,2584,
               2472,7269,9689,1759,6310,5657,2068,6703,8263,5914,10552,2253,1169):
        for i in range(256): cov46.add((st + i * s46) % mod46)
    rem46_idx = [i for _, i in sorted(((i * inv46) % mod46, i) for i in range(mod46) if i not in cov46)]
    s34, mod34 = 1621, 3464
    inv34 = pow(s34, -1, mod34)
    cov34 = {2551, 930, 2773, 1152, 2995, 1374, 3217, 1596}
    for st in (213, 2038, 1103, 2937, 3410, 0, 204, 2964, 2973, 2020, 2251):
        for i in range(256): cov34.add((st + i * s34) % mod34)
    rem34_idx = [i for _, i in sorted(((i * inv34) % mod34, i) for i in range(mod34) if i not in cov34)]
    return m448, b67, b880, b38, rem34, rem34_idx, rem46, rem46_idx, m4d, m608, m34, m46

_C = _load_consts()
_K0 = bytes.fromhex("d8c85354785a42aaec2374678577b5b2")
_K2 = bytes.fromhex("d63cd07d94b5bdc349277a19e229041d")
_IV2 = bytes(b ^ 1 for b in bytes.fromhex("2a4588b97b414c09abb9c8152bada3d5"))
_TAIL2048 = bytes.fromhex("ea5844b1a2e88bd3c45e1180e28eb5f665e448d8948b0fef6f77e53e9ccea60a")
_K4D = bytes.fromhex("22cef3a741ec0e14176185a5e4d1002e")
_ACC1_INIT = bytes.fromhex("2f65a5f1138519d1f7c50d915ba5c1b1")
_ACC2_INIT = (3, 3, 3, 2, 1, 0, 0, 0, 2, 2, 1, 2, 3, 0, 3, 2)
_PK0_68 = bytes.fromhex("ab867ffccf4a1e29b7cb06d6cf88a4d1254c78e6a6ea71567368876b54656b31")
_P2_T6 = bytes.fromhex("6529d8dd36a7d4c73f60390a839b21df")
_P2_T11 = bytes.fromhex("8c8ec6a7b4a3cc02136791ef081585e1a1d398749466167ba89dc6480c2c437f8ecc5809a9df7805d7be04f2a0545db5fa1337")
_BASE_IN = [[148, 93, 217, 61, 233, 200, 191, 236], [147, 226, 101, 236, 148, 87, 88, 125], [190, 13, 52, 99, 127, 116, 66, 253], [68, 218, 171, 187, 166, 232, 139, 33]]
_BASE_KI = [[214, 36, 152, 215, 219, 99, 136, 109], [101, 192, 144, 152, 36, 246, 211, 28], [123, 158, 146, 23, 164, 31, 253, 174], [60, 67, 226, 223, 133, 231, 109, 7]]
_BASE_O = [4125982464, 2037710891, 1543526058, 12367675]
_C_TD = (0xf2dbac64, 0xfd6dbc15, 0xb8a01a7e, 0xb7160a0f)
_C_IS = (0x0b, 0x17, 0xfb, 0xcc)
_BASIS_IDXS = (2551, 930, 2773, 1152, 2995, 1374, 3217, 1596)

_IN_LUTS = [_make_lut(b) for b in _BASE_IN]
_KI_LUTS = [_make_lut(b) for b in _BASE_KI]

def _c380(B, xk):
    out = [0] * 4096
    for i in range(4096):
        rbx = ((2 * i * i) ^ i) % 448
        idx0 = (rbx + 414) % 448
        idx2 = (idx0 + 138) % 448
        idx3 = (idx2 + 232) % 448
        out[i ^ xk] = (B[rbx] << 24) | (B[idx0] << 16) | (B[idx2] << 8) | B[idx3]
    return out

def _extract_video_key(w104: list[int], b2_l: list[int]) -> bytes:
    import struct as _struct

    inv = [0] * 256
    for x, y in enumerate(b2_l):
        inv[y] = x

    def decode(word: int) -> int:
        word &= 0xffffffff
        return (inv[word & 255]
                | (inv[(word >> 8) & 255] << 8)
                | (inv[(word >> 16) & 255] << 16)
                | (inv[(word >> 24) & 255] << 24))

    first = [decode(w104[k] ^ w104[44 + k]) for k in range(4)]
    last = [decode(w104[40 + k] ^ w104[84 + k]) for k in range(4)]
    # The four key words may be cyclically rotated in the payload; recover the
    # rotation by matching the encoded final round key against the standard
    # AES-128 key schedule expansion.
    for rot in range(4):
        key = b''.join(first[(i - rot) % 4].to_bytes(4, 'big') for i in range(4))
        round_keys = bytes(_aes_key_exp(key))
        expected_last = list(_struct.unpack('>4I', round_keys[160:176]))
        if [last[(i - rot) % 4] for i in range(4)] == expected_last:
            return key
    raise ValueError("extended payload does not contain a valid AES key schedule")


def _solve_core(
    persistent_key: bytes, *, extended_payload: bytes | None = None,
    key1: bytes | None = None, need_state: bool = True,
) -> tuple[int, int, bytes, bytes]:
    if not isinstance(persistent_key, (bytes, bytearray)):
        raise TypeError("persistent_key must be bytes or bytearray")
    pk = bytes(persistent_key)
    if len(pk) != 820:
        raise ValueError("persistent_key must be 820 bytes")

    m448, b67, b880, b38, rem34, rem34_idx, rem46, rem46_idx, m4d, m608, m34, m46 = _C

    k1 = _K0 if key1 is None else bytes(key1)
    if len(k1) != 16:
        raise ValueError("key1 must be 16 bytes")
    _iv1 = bytes.fromhex("e4fb0362d65c695199176c5334409100")
    _iv2a = bytes.fromhex("97b800cd3169371853afe5c7ed14c874")
    p1 = _aes_cbc_dec(pk[4:820], k1, _iv1)
    key2 = p1[-16:]
    key3 = _aes_cbc_dec(p1[:16], key2, _iv2a)
    p2 = _aes_cbc_dec(p1[16:-16], key3, _IV2)
    buf2048_head = bytes(b ^ 1 for b in p2)
    buf448 = bytes(buf2048_head[35 + i] ^ m448[i] for i in range(448))

    acc1 = bytearray(_ACC1_INIT)
    for i in range(448):
        x = p2[35 + i]
        acc1[i & 15] ^= (2 * x * x + x) & 255
    acc2 = list(_ACC2_INIT)
    for i in range(51):
        x = p2[505 + i]
        acc2[i & 15] ^= (2 * x * x + x) & 3
    mask = 10
    for j in range(16):
        v1, v2 = acc1[j] & 3, acc2[j] & 3
        if j in (1, 9): mask ^= (0, 12, 10, 9)[v1]
        elif j in (6, 11): mask ^= (0, 3, 5, 9)[v1]
        elif j in (0, 2, 3, 7, 13): mask ^= (0, 12, 5, 6)[v1]
        else: mask ^= (0, 3, 10, 6)[v1]
        if j in (1, 3, 12): mask ^= (0, 3, 5, 9)[v2]
        elif j in (2, 4, 8, 13, 15): mask ^= (0, 3, 10, 6)[v2]
        else: mask ^= (0, 12, 5, 6)[v2]
    m0 = [0x88, 0xe8, 0x1d, 0xfd, 0xe7, 0x2b, 0x04, 0xc2]
    if mask & 1: m0[1] ^= m0[4]
    if mask & 2: m0[3] ^= m0[6]
    if mask & 4: m0[5] ^= m0[0]
    if mask & 8: m0[7] ^= m0[2]
    m0_l, m0_i = _make_lut(m0)

    u46 = [0] * 11705
    for idx, val in zip(rem46_idx, rem46): u46[idx] = val
    u34 = bytearray(3464)
    for idx, val in zip(rem34_idx, rem34): u34[idx] = val

    def put46(start, tbl):
        p = start
        for v in tbl:
            u46[p] = v
            p += 6627
            if p >= 11705: p -= 11705
    def put34(start, tbl):
        p = start
        for v in tbl:
            u34[p] = v
            p += 1621
            if p >= 3464: p -= 3464

    in_l = [[m0_l[_IN_LUTS[j][0][m0_i[x]]] for x in range(256)] for j in range(4)]
    in_i = [[m0_l[_IN_LUTS[j][1][m0_i[x]]] for x in range(256)] for j in range(4)]
    ki_l = [[m0_l[_KI_LUTS[j][0][m0_i[x]]] for x in range(256)] for j in range(4)]
    ki_i = [[m0_l[_KI_LUTS[j][1][m0_i[x]]] for x in range(256)] for j in range(4)]

    for j, st in enumerate((2937, 1103, 2038, 213)): put34(st, [_IN_LUTS[3 - j][1][m0_i[x]] for x in range(256)])
    for j, st in enumerate((3410, 0, 204, 2964)): put34(st, ki_l[j])
    for j, st in enumerate((1355, 4576, 3775, 3420)):
        sh = 8 * j
        put46(st, [in_l[j][x] << sh for x in range(256)])
    for j, st in enumerate((7539, 10182, 0, 666)):
        sh = 8 * j
        put46(st, [in_l[j][ki_i[j][x]] << sh for x in range(256)])
    for j, st in enumerate((6370, 6960, 8375, 1046)):
        sh = 8 * j
        prev_ki = ki_i[(j - 1) & 3]
        put46(st, [ki_l[j][m0_l[_SBOX[m0_i[prev_ki[x]]]]] << sh for x in range(256)])
    def in_u32(w):
        return (in_l[0][m0_l[w & 255]]
                | (in_l[1][m0_l[(w >> 8) & 255]] << 8)
                | (in_l[2][m0_l[(w >> 16) & 255]] << 16)
                | (in_l[3][m0_l[(w >> 24) & 255]] << 24))
    for j, st in enumerate((5201, 2707, 4944, 4488)):
        im = _IMC[j]
        put46(st, [in_u32(im[m0_i[ki_i[3 - j][x]]]) for x in range(256)])
    for j, st in enumerate((10895, 8976, 5412, 456)):
        td = _TD[j]
        ct = _C_TD[j]
        put46(st, [in_u32(td[m0_i[in_i[3 - j][x]]] ^ ct) for x in range(256)])
    for j, st in enumerate((789, 3089, 6580, 2584)):
        sh = 8 * j
        ci = _C_IS[j]
        oth = _u32_map(m0_l, _BASE_O[j])
        put46(st, [(in_l[j][m0_l[_ISBOX[m0_i[in_i[j][x]]] ^ ci]] << sh) | oth for x in range(256)])

    in4d = bytes(buf448[i] ^ m4d[i] for i in range(448))
    if extended_payload is not None:
        payload = bytes(extended_payload)
        if len(payload) != 448:
            raise ValueError("extended_payload must be 448 bytes")
        u608 = bytearray(payload)
    else:
        u608 = bytearray(_aes_cbc_dec(in4d, _K4D, p2[559:575]))
    xk = (((buf448[18] & 15) << 8) | buf448[316]) ^ 0x2a7
    old16k = _c380(u608, xk)

    for i in range(445):
        w = struct.unpack_from('<I', u608, i)[0]
        w = (w * u46[(2898 + 6627 * i) % 11705]) & 0xffffffff
        struct.pack_into('<I', u608, i, w)
    for i in range(445):
        pos = 444 - i
        w = struct.unpack_from('>I', u608, pos)[0]
        w = (w * u46[(7976 - 6627 * i) % 11705]) & 0xffffffff
        struct.pack_into('>I', u608, pos, w)

    v1 = ((u608[447] << 8) | u608[446]) % 444
    v2 = ((u608[445] << 8) | u608[444]) % 444
    w104 = [
        (u608[(v1 + (4*k + 6)*v2) % 444] << 24)
        | (u608[(v1 + (4*k + 5)*v2) % 444] << 16)
        | (u608[(v1 + (4*k + 4)*v2) % 444] << 8)
        | u608[(v1 + (4*k + 3)*v2) % 444]
        for k in range(104)
    ]
    def sv(s): return u46[(s * 6627) % 11705]
    k_b1 = (u608[43] % 231) + 13
    ptr = sv(4359 + k_b1)
    b1 = [sv(5046 + ptr - 25 * j) for j in range(7)] + [sv(5126 + ptr)]
    b1_l, b1_i = _make_lut(b1)

    b2 = [u608[(v1 - (10 + j) * v2) % 444] ^ u608[(v1 - (18 + j) * v2) % 444] for j in range(8)]
    for idx, val in zip(_BASIS_IDXS, b2): u34[idx] = val
    b2_l = [0] * 256
    for x in range(256):
        v = 0
        for j in range(8):
            if (x >> (7 - j)) & 1: v ^= b2[j]
        b2_l[x] = v
    media_key = _extract_video_key(w104, b2_l)
    if not need_state:
        return 0, 0x63ec0db7, b"", media_key
    inv2020 = list(b1_i)
    for x in range(256): inv2020[b2_l[x]] = x
    t2251 = [_AFF[b1_l[_AFF_INV[inv2020[x]]]] for x in range(256)]
    put34(2973, b2_l)
    put34(2020, inv2020)
    put34(2251, t2251)

    b21_l = [b2_l[b1_l[x]] for x in range(256)]
    t4f = {}
    for st, sh in ((2068, 0), (6703, 8), (9689, 16), (5657, 24)):
        tbl = [b21_l[x] << sh for x in range(256)]
        t4f[st] = tbl; put46(st, tbl)
    for st, im in ((6310, _IMC[0]), (1759, _IMC[1]), (2472, _IMC[2]), (7269, _IMC[3])):
        tbl = [_u32_map(b21_l, im[x]) for x in range(256)]
        t4f[st] = tbl; put46(st, tbl)
    for st, td in ((10552, _TD[0]), (8263, _TD[1]), (5914, _TD[2]), (2253, _TD[3])):
        tbl = [_u32_map(b2_l, td[inv2020[x]]) for x in range(256)]
        t4f[st] = tbl; put46(st, tbl)
    put46(1169, t4f[2253])

    new16k = list(old16k) + [0, 0]
    for k in range(104): new16k[k ^ xk] = w104[k]
    for start, stride, btbl in ((3176, 1807223287, inv2020), (2920, 2111657099, b2_l), (3688, 3825960911, t2251)):
        for i in range(256):
            oi = ((i * stride) & 0xffffffff) % 4097
            base_w = new16k[oi]
            new16k[(start + i) ^ xk] = (base_w & 0xffffff00) | btbl[i]
    for start, st46, wx in (
        (2664, 7269, w104[11]), (872, 2472, w104[11]), (2408, 1759, w104[11]), (2152, 6310, w104[11]),
        (1640, 2068, w104[69]), (616, 6703, w104[69]), (1128, 9689, w104[69]), (1384, 5657, w104[69]),
        (1896, 2253, w104[44]), (3432, 5914, w104[44]), (360, 8263, w104[44]), (104, 10552, w104[44]),
    ):
        tbl = t4f[st46]
        for i in range(256):
            new16k[(start + i) ^ xk] = tbl[i] ^ wx
    new16k[4096] = (new16k[1718] & 0xfffff000) | xk
    r13 = ((2 * (new16k[42] + new16k[323] + new16k[2173]) + 0xcfa9082a) & 0xffffffff) | 16
    new16k[4097] = r13

    for i in range(4097):
        v = (new16k[i] - i) & 0xffffffff
        x = 0
        for bit in range(32):
            if ((v ^ x ^ ((x * r13) & 0xffffffff)) >> bit) & 1:
                x |= (1 << bit)
        new16k[i] = x

    out = bytearray(b"\\x00" * (0x12000 // 4))
    out[0x320:0x320+784] = buf2048_head
    out[0x320+784:0x320+816] = _TAIL2048
    out[0xb20:0xb20+448] = buf448
    out[0xce0:0xce0+67] = b67
    for i in range(16): out[0xce0 + i] ^= _K2[i] ^ key3[i]
    for i in range(51): out[0xcf0 + i] ^= _P2_T11[i] ^ p2[505 + i]
    out[0xd30:0xd30+880] = b880
    for i in range(32): out[0xd70 + i] ^= _PK0_68[i] ^ pk[68 + i]
    for i in range(16): out[0xdf4 + i] ^= _P2_T6[i] ^ p2[486 + i]
    out[0xe14:0xe24] = p2[559:575]
    struct.pack_into('<11705I', out, 0x10a0, *(u46[i] ^ m46[i] for i in range(11705)))
    out[0xc790:0xc790+3464] = bytes(u34[i] ^ m34[i] for i in range(3464))
    struct.pack_into('<4098I', out, 0xd520, *new16k)
    out[0x11530:0x11530+448] = bytes(u608[i] ^ m608[i] for i in range(448))
    out[0x11790:0x11790+38] = b38
    return 0, 0x63ec0db7, bytes(out), media_key


def solve(persistent_key: bytes, *, extended_payload: bytes | None = None, key1: bytes | None = None) -> tuple[int, int, bytes]:
    """Derive the KD table block for a persistent key and optional extended payload."""
    status, token, state, _media_key = _solve_core(
        persistent_key, extended_payload=extended_payload, key1=key1, need_state=True,
    )
    return status, token, state


def derive_video_key(
    extended_payload: bytes,
    *,
    persistent_key: bytes | None = None,
    key1: bytes | None = None,
) -> bytes:
    """Derive the 16-byte HLS video AES key from a 448-byte ExtendedCK payload.

    The ExtendedCK payload alone determines the video media key; the optional
    persistent-key wrapper only supplies session masks and may be omitted.
    """
    if not isinstance(extended_payload, (bytes, bytearray, memoryview)):
        raise TypeError("extended_payload must be bytes-like")
    payload = bytes(extended_payload)
    if len(payload) != 448:
        raise ValueError("extended_payload must be 448 bytes")
    pk = bytes(820) if persistent_key is None else bytes(persistent_key)
    if len(pk) != 820:
        raise ValueError("persistent_key must be 820 bytes")
    _status, _token, _state, media_key = _solve_core(
        pk, extended_payload=payload, key1=key1, need_state=False,
    )
    return media_key