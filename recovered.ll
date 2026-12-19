; ModuleID = 'C:\Users\admin\Documents\Codex\2026-12-19\hi\outputs\vpc-triton\out\flat.ll'
source_filename = "vpc_devirtualized"
target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-windows-msvc"

define i64 @devirtualized(i64 %input, i64 %initial_r8, i64 %initial_r9, i1 %initial_cf, i1 %initial_pf, i1 %initial_af, i1 %initial_zf, i1 %initial_sf, i1 %initial_of) {
entry:
  %0 = icmp sgt i64 %input, -1
  br i1 %0, label %n_100059_200004, label %target_check1

n_100000_200009:                                  ; preds = %n_100059_200004, %target_check1, %n_100000_200009
  %state_rax.0 = phi i64 [ %8, %n_100059_200004 ], [ %1, %n_100000_200009 ], [ %9, %target_check1 ]
  %state_rdx.0 = phi i64 [ 0, %n_100059_200004 ], [ %2, %n_100000_200009 ], [ 0, %target_check1 ]
  %1 = add i64 %state_rax.0, 3
  %2 = add i64 %state_rdx.0, 1
  %3 = add i64 %state_rdx.0, -2
  %4 = sub i64 1, %state_rdx.0
  %5 = and i64 %2, %4
  %6 = xor i64 %3, %5
  %7 = icmp slt i64 %6, 0
  br i1 %7, label %n_100000_200009, label %target_check

n_100059_200004:                                  ; preds = %entry
  %8 = add nuw i64 %input, 1
  br label %n_100000_200009

target_check:                                     ; preds = %n_100000_200009
  ret i64 %1

target_check1:                                    ; preds = %entry
  %9 = add i64 %input, -1
  br label %n_100000_200009
}
