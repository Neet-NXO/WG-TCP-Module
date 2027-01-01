#[test]
fn sizes() {
    use crate::*;
    println!("flow {} rx {} tx {} cc {} fq {} dec {} slot rx {} tx {} rec {}", size_of::<flow::Flow>(), size_of::<rx::Rx>(), size_of::<tx::Tx>(), size_of::<cc::Cc>(), size_of::<fq::Fq>(), size_of::<fec::Decoder<sys::Sym>>(), size_of::<rx::Slot>(), size_of::<tx::Slot>(), size_of::<cc::Rec>());
}
