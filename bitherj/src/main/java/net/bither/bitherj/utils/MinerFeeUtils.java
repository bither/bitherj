package net.bither.bitherj.utils;

import static net.bither.bitherj.core.Tx.MIN_NONDUST_OUTPUT;

public class MinerFeeUtils {

    public static long getFinalMinerFee(long fee, boolean isNoPrivKey) {
        long finalMinerFee = Math.max(fee, MIN_NONDUST_OUTPUT);
        // The QR decoder must not mistake the fee for a change address.
        while (isNoPrivKey && looksLikeAddress(finalMinerFee)) {
            finalMinerFee += 10;
        }
        return finalMinerFee;
    }

    private static boolean looksLikeAddress(long minerFee) {
        String minerFeeHex = Long.toHexString(minerFee);
        if (minerFeeHex.length() % 2 != 0) return false;
        try {
            return Utils.validBicoinAddress(Base58.hexToBase58WithAddress(minerFeeHex));
        } catch (Exception e) {
            e.printStackTrace();
            return false;
        }
    }

}
