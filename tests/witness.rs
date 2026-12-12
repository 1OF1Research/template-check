// Constants computed independently with Python hashlib, 2026-12-11,
// before this file was written. A = 00..1f, B = 32 bytes of 0xaa.
use template_check::*;
fn h(s:&str)->[u8;32]{parse_32(&decode_hex(s).unwrap(),"x").unwrap()}
fn a()->[u8;32]{let mut x=[0u8;32];for i in 0..32{x[i]=i as u8;}x}
fn script(c:&str)->Vec<u8>{decode_hex(&format!("6a24aa21a9ed{c}")).unwrap()}
#[test] fn two_tx_value_and_root(){
 let r=check_witness_commitment(&[script("91dcd641d2fc85d59990a5142837d3e601993ec7de3a5ca5e9df947e3028890f")],&[0;32],&[[0x99;32],a()]).unwrap();
 assert!(r.value_matches); assert_eq!(encode_hex(&r.witness_root_internal),"c7d4272a57977f661fbd79300a1bbfff2e4357cc44147a8211aa763f9f1b3a6c");}
#[test] fn coinbase_wtxid_is_ignored_by_definition(){
 // Sensitivity in the other direction: any coinbase value, same root.
 assert_eq!(witness_root(&[[0xff;32],a()]).unwrap(),witness_root(&[[0;32],a()]).unwrap());
 // And the naive generic merkle over the real coinbase id differs.
 assert_ne!(merkle_root(&[[0xff;32],a()]).unwrap(),witness_root(&[[0xff;32],a()]).unwrap());}
#[test] fn three_tx_nonzero_reserved(){
 let r=check_witness_commitment(&[vec![0x51],script("6444ca6e7707e32fb8ffdd35682ca088b7286a19691bdafcac439c5e68952f1b")],&[0x11;32],&[[7;32],a(),[0xaa;32]]).unwrap();
 assert!(r.value_matches); assert_eq!(r.commitment.output_index,1);
 assert_eq!(encode_hex(&r.witness_root_internal),"801744c9a33f8a6a242affcbd1d38a5bb1c55ea1e14060f7f2bd7760df9981f3");}
#[test] fn one_flipped_wtxid_or_reserved_byte_breaks_it(){
 let s=script("91dcd641d2fc85d59990a5142837d3e601993ec7de3a5ca5e9df947e3028890f");
 let mut b=a(); b[31]^=1;
 assert!(!check_witness_commitment(&[s.clone()],&[0;32],&[[0;32],b]).unwrap().value_matches);
 let mut res=[0u8;32]; res[0]=1;
 assert!(!check_witness_commitment(&[s],&res,&[[0;32],a()]).unwrap().value_matches);}
#[test] fn empty_and_shapeless_are_errors_not_passes(){
 assert!(witness_root(&[]).is_err());
 assert!(check_witness_commitment(&[vec![0x6a]],&[0;32],&[[0;32]]).is_err());
 assert!(check_witness_commitment(&[],&[0;32],&[[0;32]]).is_err());}
#[test] fn highest_match_wins_even_when_lower_would_pass(){
 let good=script("91dcd641d2fc85d59990a5142837d3e601993ec7de3a5ca5e9df947e3028890f");
 let bad=script(&"00".repeat(32));
 let r=check_witness_commitment(&[good,bad],&[0;32],&[[0;32],a()]).unwrap();
 assert_eq!(r.commitment.output_index,1); assert!(!r.value_matches);}
#[test] fn coinbase_only_constant(){
 let r=check_witness_commitment(&[script("e2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf9")],&[0;32],&[h(&"ff".repeat(32))]).unwrap();
 assert!(r.value_matches); assert_eq!(r.witness_root_internal,[0;32]);}

#[test] fn stack_shape_gates_the_value_verdict(){
 let s=script("91dcd641d2fc85d59990a5142837d3e601993ec7de3a5ca5e9df947e3028890f");
 assert!(check_witness_commitment_with_stack(&[s.clone()],&[vec![0;32]],&[[0;32],a()]).unwrap().value_matches);
 // Same matching value, wrong stack: no verdict at all.
 for bad in [vec![],vec![vec![0;31]],vec![vec![0;33]],vec![vec![0;32],vec![0;32]]]{
  assert!(check_witness_commitment_with_stack(&[s.clone()],&bad,&[[0;32],a()]).is_err());}}
#[test] fn witness_root_duplication_ambiguity_and_trailing_bytes(){
 assert_eq!(witness_root(&[[9;32],a(),[0xaa;32]]).unwrap(),
            witness_root(&[[9;32],a(),[0xaa;32],[0xaa;32]]).unwrap());
 let mut s=script("91dcd641d2fc85d59990a5142837d3e601993ec7de3a5ca5e9df947e3028890f");
 s.extend([0xde,0xad]); // BIP141: byte 39 onward has no consensus meaning
 assert!(check_witness_commitment(&[s],&[0;32],&[[0;32],a()]).unwrap().value_matches);}
#[test] fn signed_version_and_height_ceiling(){
 let mut raw=[0u8;80]; raw[..4].copy_from_slice(&[0xff;4]);
 let h=parse_header(&raw).unwrap(); assert_eq!(h.version,u32::MAX); assert_eq!(h.version_signed(),-1);
 assert_eq!(bip34_expected_prefix(u32::MAX),vec![5,0xff,0xff,0xff,0xff,0]);}
#[test] fn cli_witness_malformed_shapes(){
 let bin=env!("CARGO_BIN_EXE_template-check");
 let run=|v:&[&str]|std::process::Command::new(bin).args(v).output().unwrap().status.code();
 let (z,s)=("00".repeat(32),"6a24aa21a9ed".to_string()+"00".repeat(32).as_str());
 assert_eq!(run(&["witness",&z,&s,&z,&z]),Some(2)); // no separator
 assert_eq!(run(&["witness",&z,&s,"--",&z,"--"]),Some(1)); // second separator is not a wtxid
 assert_eq!(run(&["witness",&"00".repeat(31),&s,"--",&z]),Some(1));
 assert_eq!(run(&["witness",&z,&s,"--",&"00".repeat(33)]),Some(1));
 assert_eq!(run(&["witness",&z,"6a","--",&z]),Some(1)); // shapeless, not a pass
 assert_eq!(run(&["witness",&z,&s,"--"]),Some(2));}
