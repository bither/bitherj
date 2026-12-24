package net.bither.bitherj.message;

import net.bither.bitherj.utils.Sha256Hash;

import java.io.IOException;
import java.io.OutputStream;

/** Outbound BIP37 filteradd for one transaction ID. */
public final class FilterAddMessage extends Message {
    private final Sha256Hash txid;

    public FilterAddMessage(Sha256Hash txid) {
        this.txid = txid;
        length = 1 + txid.getBytes().length;
    }

    @Override protected void bitcoinSerializeToStream(OutputStream stream) throws IOException {
        byte[] hash = txid.getBytes();
        stream.write(hash.length); // CompactSize for a 32-byte hash
        stream.write(hash);
    }

    @Override protected void parse() {
        // This wallet only sends filteradd.
    }
}
