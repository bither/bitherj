package net.bither.bitherj.message;

import com.google.common.primitives.Bytes;
import net.bither.bitherj.exception.ProtocolException;
import net.bither.bitherj.utils.VarInt;
import org.junit.Test;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

public class MessageLengthTest {
    @Test public void acceptsEmptyStringAndExactRemainingUtf8Bytes() {
        RejectMessage message = new RejectMessage(new byte[]{0, 1, 2, (byte) 0xc3, (byte) 0xa9});
        assertEquals("", message.getRejectedMessage());
        assertEquals("é", message.getReasonString());
    }

    @Test(expected = ProtocolException.class)
    public void rejectsStringLengthBeforeNarrowingToInt() {
        new RejectMessage(Bytes.concat(new byte[]{0, 1}, new VarInt(1L << 32).encode()));
    }

    @Test public void acceptsCompleteHashAndFlagsAtNonzeroOffset() {
        byte[] tree = Bytes.concat(new byte[]{1, 0, 0, 0, 1}, new byte[32], new byte[]{1, 1});
        PartialMerkleTree parsed = new PartialMerkleTree(Bytes.concat(new byte[80], tree), 80);
        assertArrayEquals(tree, parsed.bitcoinSerialize());
    }

    @Test(expected = ProtocolException.class)
    public void rejectsHashCountBeforeNarrowingToInt() {
        new PartialMerkleTree(Bytes.concat(new byte[]{1, 0, 0, 0},
                new VarInt(1L << 32).encode(), new byte[]{0}), 0);
    }
}
