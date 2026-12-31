//! S-box and inverse S-box (Boyar-Peralta-Calik)

use super::{Word, scratch::Scratch};

/// Bitsliced implementation of the AES Sbox based on Boyar, Peralta and Calik.
///
/// See: <http://www.cs.yale.edu/homes/peralta/CircuitStuff/SLP_AES_113.txt>
///
/// Note that the 4 bitwise NOT are moved to the key schedule.
#[inline(never)]
pub(super) fn sub_bytes<W: Word>(state: &mut [W]) {
    #[cfg(feature = "zeroize")]
    let _registers = crate::ExitRegisters::new();
    debug_assert_eq!(state.len(), 8);
    let mut work = Scratch::<W, 121>::new();

    // Scheduled using https://github.com/Ko-/aes-armcortexm/tree/public/scheduler

    let u7 = work.set::<0>(state[0]);
    let u6 = work.set::<1>(state[1]);
    let u5 = work.set::<2>(state[2]);
    let u4 = work.set::<3>(state[3]);
    let u3 = work.set::<4>(state[4]);
    let u2 = work.set::<5>(state[5]);
    let u1 = work.set::<6>(state[6]);
    let u0 = work.set::<7>(state[7]);

    let y14 = work.set::<8>(work.get(u3) ^ work.get(u5));
    let y13 = work.set::<9>(work.get(u0) ^ work.get(u6));
    let y12 = work.set::<10>(work.get(y13) ^ work.get(y14));
    let t1 = work.set::<11>(work.get(u4) ^ work.get(y12));
    let y15 = work.set::<12>(work.get(t1) ^ work.get(u5));
    let t2 = work.set::<13>(work.get(y12) & work.get(y15));
    let y6 = work.set::<14>(work.get(y15) ^ work.get(u7));
    let y20 = work.set::<15>(work.get(t1) ^ work.get(u1));
    let y9 = work.set::<16>(work.get(u0) ^ work.get(u3));
    let y11 = work.set::<17>(work.get(y20) ^ work.get(y9));
    let t12 = work.set::<18>(work.get(y9) & work.get(y11));
    let y7 = work.set::<19>(work.get(u7) ^ work.get(y11));
    let y8 = work.set::<20>(work.get(u0) ^ work.get(u5));
    let t0 = work.set::<21>(work.get(u1) ^ work.get(u2));
    let y10 = work.set::<22>(work.get(y15) ^ work.get(t0));
    let y17 = work.set::<23>(work.get(y10) ^ work.get(y11));
    let t13 = work.set::<24>(work.get(y14) & work.get(y17));
    let t14 = work.set::<25>(work.get(t13) ^ work.get(t12));
    let y19 = work.set::<26>(work.get(y10) ^ work.get(y8));
    let t15 = work.set::<27>(work.get(y8) & work.get(y10));
    let t16 = work.set::<28>(work.get(t15) ^ work.get(t12));
    let y16 = work.set::<29>(work.get(t0) ^ work.get(y11));
    let y21 = work.set::<30>(work.get(y13) ^ work.get(y16));
    let t7 = work.set::<31>(work.get(y13) & work.get(y16));
    let y18 = work.set::<32>(work.get(u0) ^ work.get(y16));
    let y1 = work.set::<33>(work.get(t0) ^ work.get(u7));
    let y4 = work.set::<34>(work.get(y1) ^ work.get(u3));
    let t5 = work.set::<35>(work.get(y4) & work.get(u7));
    let t6 = work.set::<36>(work.get(t5) ^ work.get(t2));
    let t18 = work.set::<37>(work.get(t6) ^ work.get(t16));
    let t22 = work.set::<38>(work.get(t18) ^ work.get(y19));
    let y2 = work.set::<39>(work.get(y1) ^ work.get(u0));
    let t10 = work.set::<40>(work.get(y2) & work.get(y7));
    let t11 = work.set::<41>(work.get(t10) ^ work.get(t7));
    let t20 = work.set::<42>(work.get(t11) ^ work.get(t16));
    let t24 = work.set::<43>(work.get(t20) ^ work.get(y18));
    let y5 = work.set::<44>(work.get(y1) ^ work.get(u6));
    let t8 = work.set::<45>(work.get(y5) & work.get(y1));
    let t9 = work.set::<46>(work.get(t8) ^ work.get(t7));
    let t19 = work.set::<47>(work.get(t9) ^ work.get(t14));
    let t23 = work.set::<48>(work.get(t19) ^ work.get(y21));
    let y3 = work.set::<49>(work.get(y5) ^ work.get(y8));
    let t3 = work.set::<50>(work.get(y3) & work.get(y6));
    let t4 = work.set::<51>(work.get(t3) ^ work.get(t2));
    let t17 = work.set::<52>(work.get(t4) ^ work.get(y20));
    let t21 = work.set::<53>(work.get(t17) ^ work.get(t14));
    let t26 = work.set::<54>(work.get(t21) & work.get(t23));
    let t27 = work.set::<55>(work.get(t24) ^ work.get(t26));
    let t31 = work.set::<56>(work.get(t22) ^ work.get(t26));
    let t25 = work.set::<57>(work.get(t21) ^ work.get(t22));
    let t28 = work.set::<58>(work.get(t25) & work.get(t27));
    let t29 = work.set::<59>(work.get(t28) ^ work.get(t22));
    let z14 = work.set::<60>(work.get(t29) & work.get(y2));
    let z5 = work.set::<61>(work.get(t29) & work.get(y7));
    let t30 = work.set::<62>(work.get(t23) ^ work.get(t24));
    let t32 = work.set::<63>(work.get(t31) & work.get(t30));
    let t33 = work.set::<64>(work.get(t32) ^ work.get(t24));
    let t35 = work.set::<65>(work.get(t27) ^ work.get(t33));
    let t36 = work.set::<66>(work.get(t24) & work.get(t35));
    let t38 = work.set::<67>(work.get(t27) ^ work.get(t36));
    let t39 = work.set::<68>(work.get(t29) & work.get(t38));
    let t40 = work.set::<69>(work.get(t25) ^ work.get(t39));
    let t43 = work.set::<70>(work.get(t29) ^ work.get(t40));
    let z3 = work.set::<71>(work.get(t43) & work.get(y16));
    let tc12 = work.set::<72>(work.get(z3) ^ work.get(z5));
    let z12 = work.set::<73>(work.get(t43) & work.get(y13));
    let z13 = work.set::<74>(work.get(t40) & work.get(y5));
    let z4 = work.set::<75>(work.get(t40) & work.get(y1));
    let tc6 = work.set::<76>(work.get(z3) ^ work.get(z4));
    let t34 = work.set::<77>(work.get(t23) ^ work.get(t33));
    let t37 = work.set::<78>(work.get(t36) ^ work.get(t34));
    let t41 = work.set::<79>(work.get(t40) ^ work.get(t37));
    let z8 = work.set::<80>(work.get(t41) & work.get(y10));
    let z17 = work.set::<81>(work.get(t41) & work.get(y8));
    let t44 = work.set::<82>(work.get(t33) ^ work.get(t37));
    let z0 = work.set::<83>(work.get(t44) & work.get(y15));
    let z9 = work.set::<84>(work.get(t44) & work.get(y12));
    let z10 = work.set::<85>(work.get(t37) & work.get(y3));
    let z1 = work.set::<86>(work.get(t37) & work.get(y6));
    let tc5 = work.set::<87>(work.get(z1) ^ work.get(z0));
    let tc11 = work.set::<88>(work.get(tc6) ^ work.get(tc5));
    let z11 = work.set::<89>(work.get(t33) & work.get(y4));
    let t42 = work.set::<90>(work.get(t29) ^ work.get(t33));
    let t45 = work.set::<91>(work.get(t42) ^ work.get(t41));
    let z7 = work.set::<92>(work.get(t45) & work.get(y17));
    let tc8 = work.set::<93>(work.get(z7) ^ work.get(tc6));
    let z16 = work.set::<94>(work.get(t45) & work.get(y14));
    let z6 = work.set::<95>(work.get(t42) & work.get(y11));
    let tc16 = work.set::<96>(work.get(z6) ^ work.get(tc8));
    let z15 = work.set::<97>(work.get(t42) & work.get(y9));
    let tc20 = work.set::<98>(work.get(z15) ^ work.get(tc16));
    let tc1 = work.set::<99>(work.get(z15) ^ work.get(z16));
    let tc2 = work.set::<100>(work.get(z10) ^ work.get(tc1));
    let tc21 = work.set::<101>(work.get(tc2) ^ work.get(z11));
    let tc3 = work.set::<102>(work.get(z9) ^ work.get(tc2));
    let s0 = work.set::<103>(work.get(tc3) ^ work.get(tc16));
    let s3 = work.set::<104>(work.get(tc3) ^ work.get(tc11));
    let s1 = work.set::<105>(work.get(s3) ^ work.get(tc16));
    let tc13 = work.set::<106>(work.get(z13) ^ work.get(tc1));
    let z2 = work.set::<107>(work.get(t33) & work.get(u7));
    let tc4 = work.set::<108>(work.get(z0) ^ work.get(z2));
    let tc7 = work.set::<109>(work.get(z12) ^ work.get(tc4));
    let tc9 = work.set::<110>(work.get(z8) ^ work.get(tc7));
    let tc10 = work.set::<111>(work.get(tc8) ^ work.get(tc9));
    let tc17 = work.set::<112>(work.get(z14) ^ work.get(tc10));
    let s5 = work.set::<113>(work.get(tc21) ^ work.get(tc17));
    let tc26 = work.set::<114>(work.get(tc17) ^ work.get(tc20));
    let s2 = work.set::<115>(work.get(tc26) ^ work.get(z17));
    let tc14 = work.set::<116>(work.get(tc4) ^ work.get(tc12));
    let tc18 = work.set::<117>(work.get(tc13) ^ work.get(tc14));
    let s6 = work.set::<118>(work.get(tc10) ^ work.get(tc18));
    let s7 = work.set::<119>(work.get(z12) ^ work.get(tc18));
    let s4 = work.set::<120>(work.get(tc14) ^ work.get(s3));

    state[0] = work.get(s7);
    state[1] = work.get(s6);
    state[2] = work.get(s5);
    state[3] = work.get(s4);
    state[4] = work.get(s3);
    state[5] = work.get(s2);
    state[6] = work.get(s1);
    state[7] = work.get(s0);
}

/// Note that the 4 bitwise NOT are accounted for here so that it is a true
/// inverse of `sub_bytes`.
#[inline(never)]
pub(super) fn inv_sub_bytes<W: Word>(state: &mut [W]) {
    #[cfg(feature = "zeroize")]
    let _registers = crate::ExitRegisters::new();
    debug_assert_eq!(state.len(), 8);
    let mut work = Scratch::<W, 135>::new();

    // Scheduled using https://github.com/Ko-/aes-armcortexm/tree/public/scheduler

    let u7 = work.set::<0>(state[0]);
    let u6 = work.set::<1>(state[1]);
    let u5 = work.set::<2>(state[2]);
    let u4 = work.set::<3>(state[3]);
    let u3 = work.set::<4>(state[4]);
    let u2 = work.set::<5>(state[5]);
    let u1 = work.set::<6>(state[6]);
    let u0 = work.set::<7>(state[7]);

    let t23 = work.set::<8>(work.get(u0) ^ work.get(u3));
    let t8 = work.set::<9>(work.get(u1) ^ work.get(t23));
    let m2 = work.set::<10>(work.get(t23) & work.get(t8));
    let t4 = work.set::<11>(work.get(u4) ^ work.get(t8));
    let t22 = work.set::<12>(work.get(u1) ^ work.get(u3));
    let t2 = work.set::<13>(work.get(u0) ^ work.get(u1));
    let t1 = work.set::<14>(work.get(u3) ^ work.get(u4));
    let t9 = work.set::<15>(work.get(u7) ^ work.get(t1));
    let m7 = work.set::<16>(work.get(t22) & work.get(t9));
    let t24 = work.set::<17>(work.get(u4) ^ work.get(u7));
    let t10 = work.set::<18>(work.get(t2) ^ work.get(t24));
    let m14 = work.set::<19>(work.get(t2) & work.get(t10));
    let r5 = work.set::<20>(work.get(u6) ^ work.get(u7));
    let t3 = work.set::<21>(work.get(t1) ^ work.get(r5));
    let t13 = work.set::<22>(work.get(t2) ^ work.get(r5));
    let t19 = work.set::<23>(work.get(t22) ^ work.get(r5));
    let t17 = work.set::<24>(work.get(u2) ^ work.get(t19));
    let t25 = work.set::<25>(work.get(u2) ^ work.get(t1));
    let r13 = work.set::<26>(work.get(u1) ^ work.get(u6));
    let t20 = work.set::<27>(work.get(t24) ^ work.get(r13));
    let m9 = work.set::<28>(work.get(t20) & work.get(t17));
    let r17 = work.set::<29>(work.get(u2) ^ work.get(u5));
    let t6 = work.set::<30>(work.get(t22) ^ work.get(r17));
    let m1 = work.set::<31>(work.get(t13) & work.get(t6));
    let y5 = work.set::<32>(work.get(u0) ^ work.get(r17));
    let m4 = work.set::<33>(work.get(t19) & work.get(y5));
    let m5 = work.set::<34>(work.get(m4) ^ work.get(m1));
    let m17 = work.set::<35>(work.get(m5) ^ work.get(t24));
    let r18 = work.set::<36>(work.get(u5) ^ work.get(u6));
    let t27 = work.set::<37>(work.get(t1) ^ work.get(r18));
    let t15 = work.set::<38>(work.get(t10) ^ work.get(t27));
    let m11 = work.set::<39>(work.get(t1) & work.get(t15));
    let m15 = work.set::<40>(work.get(m14) ^ work.get(m11));
    let m21 = work.set::<41>(work.get(m17) ^ work.get(m15));
    let m12 = work.set::<42>(work.get(t4) & work.get(t27));
    let m13 = work.set::<43>(work.get(m12) ^ work.get(m11));
    let t14 = work.set::<44>(work.get(t10) ^ work.get(r18));
    let m3 = work.set::<45>(work.get(t14) ^ work.get(m1));
    let m16 = work.set::<46>(work.get(m3) ^ work.get(m2));
    let m20 = work.set::<47>(work.get(m16) ^ work.get(m13));
    let r19 = work.set::<48>(work.get(u2) ^ work.get(u4));
    let t16 = work.set::<49>(work.get(r13) ^ work.get(r19));
    let t26 = work.set::<50>(work.get(t3) ^ work.get(t16));
    let m6 = work.set::<51>(work.get(t3) & work.get(t16));
    let m8 = work.set::<52>(work.get(t26) ^ work.get(m6));
    let m18 = work.set::<53>(work.get(m8) ^ work.get(m7));
    let m22 = work.set::<54>(work.get(m18) ^ work.get(m13));
    let m25 = work.set::<55>(work.get(m22) & work.get(m20));
    let m26 = work.set::<56>(work.get(m21) ^ work.get(m25));
    let m10 = work.set::<57>(work.get(m9) ^ work.get(m6));
    let m19 = work.set::<58>(work.get(m10) ^ work.get(m15));
    let m23 = work.set::<59>(work.get(m19) ^ work.get(t25));
    let m28 = work.set::<60>(work.get(m23) ^ work.get(m25));
    let m24 = work.set::<61>(work.get(m22) ^ work.get(m23));
    let m30 = work.set::<62>(work.get(m26) & work.get(m24));
    let m39 = work.set::<63>(work.get(m23) ^ work.get(m30));
    let m48 = work.set::<64>(work.get(m39) & work.get(y5));
    let m57 = work.set::<65>(work.get(m39) & work.get(t19));
    let m36 = work.set::<66>(work.get(m24) ^ work.get(m25));
    let m31 = work.set::<67>(work.get(m20) & work.get(m23));
    let m27 = work.set::<68>(work.get(m20) ^ work.get(m21));
    let m32 = work.set::<69>(work.get(m27) & work.get(m31));
    let m29 = work.set::<70>(work.get(m28) & work.get(m27));
    let m37 = work.set::<71>(work.get(m21) ^ work.get(m29));
    let m42 = work.set::<72>(work.get(m37) ^ work.get(m39));
    let m52 = work.set::<73>(work.get(m42) & work.get(t15));
    let m61 = work.set::<74>(work.get(m42) & work.get(t1));
    let p0 = work.set::<75>(work.get(m52) ^ work.get(m61));
    let p16 = work.set::<76>(work.get(m57) ^ work.get(m61));
    let m60 = work.set::<77>(work.get(m37) & work.get(t20));
    let m51 = work.set::<78>(work.get(m37) & work.get(t17));
    let m33 = work.set::<79>(work.get(m27) ^ work.get(m25));
    let m38 = work.set::<80>(work.get(m32) ^ work.get(m33));
    let m43 = work.set::<81>(work.get(m37) ^ work.get(m38));
    let m49 = work.set::<82>(work.get(m43) & work.get(t16));
    let p6 = work.set::<83>(work.get(m49) ^ work.get(m60));
    let p13 = work.set::<84>(work.get(m49) ^ work.get(m51));
    let m58 = work.set::<85>(work.get(m43) & work.get(t3));
    let m50 = work.set::<86>(work.get(m38) & work.get(t9));
    let m59 = work.set::<87>(work.get(m38) & work.get(t22));
    let p1 = work.set::<88>(work.get(m58) ^ work.get(m59));
    let p7 = work.set::<89>(work.get(p0) ^ work.get(p1));
    let m34 = work.set::<90>(work.get(m21) & work.get(m22));
    let m35 = work.set::<91>(work.get(m24) & work.get(m34));
    let m40 = work.set::<92>(work.get(m35) ^ work.get(m36));
    let m41 = work.set::<93>(work.get(m38) ^ work.get(m40));
    let m45 = work.set::<94>(work.get(m42) ^ work.get(m41));
    let m53 = work.set::<95>(work.get(m45) & work.get(t27));
    let p8 = work.set::<96>(work.get(m50) ^ work.get(m53));
    let p23 = work.set::<97>(work.get(p7) ^ work.get(p8));
    let m62 = work.set::<98>(work.get(m45) & work.get(t4));
    let p14 = work.set::<99>(work.get(m49) ^ work.get(m62));
    let s6 = work.set::<100>(work.get(p14) ^ work.get(p23));
    let m54 = work.set::<101>(work.get(m41) & work.get(t10));
    let p2 = work.set::<102>(work.get(m54) ^ work.get(m62));
    let p22 = work.set::<103>(work.get(p2) ^ work.get(p7));
    let s0 = work.set::<104>(work.get(p13) ^ work.get(p22));
    let p17 = work.set::<105>(work.get(m58) ^ work.get(p2));
    let p15 = work.set::<106>(work.get(m54) ^ work.get(m59));
    let m63 = work.set::<107>(work.get(m41) & work.get(t2));
    let m44 = work.set::<108>(work.get(m39) ^ work.get(m40));
    let m46 = work.set::<109>(work.get(m44) & work.get(t6));
    let p5 = work.set::<110>(work.get(m46) ^ work.get(m51));
    let p18 = work.set::<111>(work.get(m63) ^ work.get(p5));
    let p24 = work.set::<112>(work.get(p5) ^ work.get(p7));
    let p12 = work.set::<113>(work.get(m46) ^ work.get(m48));
    let s3 = work.set::<114>(work.get(p12) ^ work.get(p22));
    let m55 = work.set::<115>(work.get(m44) & work.get(t13));
    let p9 = work.set::<116>(work.get(m55) ^ work.get(m63));
    let s7 = work.set::<117>(work.get(p9) ^ work.get(p16));
    let m47 = work.set::<118>(work.get(m40) & work.get(t8));
    let p3 = work.set::<119>(work.get(m47) ^ work.get(m50));
    let p19 = work.set::<120>(work.get(p2) ^ work.get(p3));
    let s5 = work.set::<121>(work.get(p19) ^ work.get(p24));
    let p11 = work.set::<122>(work.get(p0) ^ work.get(p3));
    let p26 = work.set::<123>(work.get(p9) ^ work.get(p11));
    let m56 = work.set::<124>(work.get(m40) & work.get(t23));
    let p4 = work.set::<125>(work.get(m48) ^ work.get(m56));
    let p20 = work.set::<126>(work.get(p4) ^ work.get(p6));
    let p29 = work.set::<127>(work.get(p15) ^ work.get(p20));
    let s1 = work.set::<128>(work.get(p26) ^ work.get(p29));
    let p10 = work.set::<129>(work.get(m57) ^ work.get(p4));
    let p27 = work.set::<130>(work.get(p10) ^ work.get(p18));
    let s4 = work.set::<131>(work.get(p23) ^ work.get(p27));
    let p25 = work.set::<132>(work.get(p6) ^ work.get(p10));
    let p28 = work.set::<133>(work.get(p11) ^ work.get(p25));
    let s2 = work.set::<134>(work.get(p17) ^ work.get(p28));

    state[0] = work.get(s7);
    state[1] = work.get(s6);
    state[2] = work.get(s5);
    state[3] = work.get(s4);
    state[4] = work.get(s3);
    state[5] = work.get(s2);
    state[6] = work.get(s1);
    state[7] = work.get(s0);
}

/// NOT operations that are omitted in S-box.
#[inline]
pub(super) fn sub_bytes_nots<W: Word>(state: &mut [W]) {
    debug_assert_eq!(state.len(), 8);
    state[0] = !state[0];
    state[1] = !state[1];
    state[5] = !state[5];
    state[6] = !state[6];
}
