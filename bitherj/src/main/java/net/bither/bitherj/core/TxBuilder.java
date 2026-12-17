/*
* Copyright 2014 http://Bither.net
*
* Licensed under the Apache License, Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
* You may obtain a copy of the License at
*
*    http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law or agreed to in writing, software
* distributed under the License is distributed on an "AS IS" BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the specific language governing permissions and
* limitations under the License.
*/

package net.bither.bitherj.core;

import com.google.common.primitives.UnsignedLongs;

import net.bither.bitherj.BitherjSettings;
import net.bither.bitherj.db.AbstractDb;
import net.bither.bitherj.exception.TxBuilderException;
import net.bither.bitherj.script.Script;
import net.bither.bitherj.script.ScriptBuilder;
import net.bither.bitherj.utils.MinerFeeUtils;
import net.bither.bitherj.utils.Utils;
import net.bither.bitherj.utils.VarInt;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

public class TxBuilder {
    private static TxBuilder uniqueInstance = new TxBuilder();
    protected static long TX_FREE_MIN_PRIORITY = 57600000l;

    private final TxBuilderEmptyWallet emptyWallet = new TxBuilderEmptyWallet();
    private List<TxBuilderProtocol> txBuilders = new ArrayList<TxBuilderProtocol>();

    TxBuilder() {
        txBuilders.add(new TxBuilderDefault());
    }

    public static TxBuilder getInstance() {
        return uniqueInstance;
    }

    public Tx buildTxFromAllAddress(List<Out> unspendOuts, String changeAddress, List<Long> amounts, List<String> addresses, Long dynamicFeeBase, boolean isNoPrivKey) throws TxBuilderException {

        long value = 0;
        for (long amount : amounts) {
            value += amount;
        }

        long balance = getAmount(unspendOuts);
        if (value > balance) {
            throw new TxBuilderException.TxBuilderNotEnoughMoneyException(value - balance);
        }

        if (value == balance) {
            Tx payment = prepareTx(amounts, addresses);
            Tx sweep = emptyWallet.buildTx(changeAddress, unspendOuts,
                    payment, dynamicFeeBase, isNoPrivKey);
            return validateSweep(sweep, payment, Coin.BTC);
        }

        for (long amount : amounts) {
            if (amount < Tx.MIN_NONDUST_OUTPUT) {
                throw new TxBuilderException(TxBuilderException.ERR_TX_DUST_OUT_CODE);
            }
        }

        for (TxBuilderProtocol builder : this.txBuilders) {
            Tx tx = builder.buildTx(changeAddress, unspendOuts, prepareTx(amounts, addresses), dynamicFeeBase, isNoPrivKey);
            if (tx != null) return tx;
        }
        throw new TxBuilderException(TxBuilderException.ERR_TX_NOT_ENOUGH_FEE_CODE);
    }

    public List<Tx> buildSplitCoinTxsFromAllAddress(List<Out> unspendOuts, String changeAddress, List<Long> amounts, List<String> addresses, SplitCoin splitCoin, boolean isNoPrivKey) throws TxBuilderException {
        long value = 0;
        for (long amount : amounts) {
            value += amount;
        }

        if (value > getAmount(unspendOuts)) {
            throw new TxBuilderException.TxBuilderNotEnoughMoneyException(value - TxBuilder.getAmount(unspendOuts));
        }

        List<Tx> emptyWalletTxs = getEmptyWalletTxs(addresses, changeAddress, unspendOuts, 1, splitCoin, isNoPrivKey);
        return validateSplitResult(emptyWalletTxs, unspendOuts);
    }

    private List<Tx> getEmptyWalletTxs(List<String> addresses, String changeAddress, List<Out> unspendOuts, int splitNumber, SplitCoin splitCoin, boolean isNoPrivKey) {
        List<Tx> emptyWalletTxs = new ArrayList<Tx>();
        int count = (unspendOuts.size() % splitNumber == (splitNumber - 1) && splitNumber != 1) ? (unspendOuts.size() / splitNumber + 1) : unspendOuts.size() / splitNumber;
        for (int i = 0; i < splitNumber; i++) {
            int fromIndex = i * count;
            int toIndex = fromIndex + Math.min(count, unspendOuts.size() - fromIndex);
            List<Out> outs = unspendOuts.subList(fromIndex, toIndex);
            List<Long> amounts = Arrays.asList(TxBuilder.getAmount(outs));
            Tx emptyWalletTx = emptyWallet.buildTx(changeAddress, outs, prepareTx(amounts, addresses), null, isNoPrivKey, splitCoin.getCoin());
            if (emptyWalletTx != null && TxBuilder.estimationTxSize(unspendOuts, emptyWalletTx.getOuts().size()) <= BitherjSettings.MAX_TX_SIZE) {
                emptyWalletTx.setCoin(splitCoin.getCoin());
                emptyWalletTxs.add(emptyWalletTx);
            } else if (emptyWalletTx != null) {
                if (count == 1) {
                    return null;
                }
                return getEmptyWalletTxs(addresses, changeAddress, unspendOuts, splitNumber + 1, splitCoin, isNoPrivKey);
            }
        }
        return emptyWalletTxs;
    }

    public Tx buildTx(Address address, String changeAddress, List<Long> amounts, List<String> addresses, Coin coin, Long dynamicFeeBase, boolean isNoPrivKey) throws TxBuilderException {
        Script scriptPubKey = null;
        if (address.isHDM()) {
            scriptPubKey = new Script(address.getPubKey());
        } else {
            scriptPubKey = ScriptBuilder.createOutputScript(address.address);
        }

        if (Utils.isEmpty(changeAddress)) {
            changeAddress = address.getAddress();
        }
        long value = 0;
        for (long amount : amounts) {
            value += amount;
        }
        List<Tx> unspendTxs;
        List<Out> unspendOuts;
        if (coin == Coin.BTC) {
            unspendTxs = AbstractDb.txProvider.getUnspendTxWithAddress(address.getAddress());
            unspendOuts = getUnspendOuts(unspendTxs);
        } else {
            unspendOuts = AbstractDb.txProvider.getUnspentOutputByBlockNo(coin.getForkBlockHeight(), address.getAddress());
            unspendTxs = AbstractDb.txProvider.getUnspendTxWithAddress(address.getAddress(), unspendOuts);
        }
        long balance = getAmount(unspendOuts);
        if (value > balance) {
            throw new TxBuilderException.TxBuilderNotEnoughMoneyException(value - balance);
        }

        List<Tx> preferred = unspendTxs;
        if (value == balance) {
            Tx payment = prepareTx(amounts, addresses);
            Tx sweep = emptyWallet.buildTx(address, changeAddress, unspendTxs,
                    payment, dynamicFeeBase, isNoPrivKey);
            // Preserve the default builder fallback for fork coins.
            if (coin == Coin.BTC || sweep != null) return validateSweep(sweep, payment, coin);
        } else if (coin == Coin.BTC && !address.isHDM() && !address.isHDAccount()) {
            // Prefer confirmed receipts and our own change. Retry with all inputs if the fee requires it.
            List<Tx> spendable = new ArrayList<>();
            long pending = 0;
            for (Tx parent : unspendTxs) {
                if (parent.getBlockNo() == Tx.TX_UNCONFIRMED && parent.getSource() == Tx.SourceType.network.getValue()) {
                    pending += parent.getOuts().get(0).getOutValue();
                } else {
                    spendable.add(parent);
                }
            }
            if (value < balance - pending) preferred = spendable;
        }

        for (long amount : amounts) {
            if (amount < Tx.MIN_NONDUST_OUTPUT) {
                throw new TxBuilderException(TxBuilderException.ERR_TX_DUST_OUT_CODE);
            }
        }

        boolean mayMaxTxSize = false;
        List<Tx> txs = new ArrayList<Tx>();
        for (TxBuilderProtocol builder : this.txBuilders) {
            Tx tx = builder.buildTx(address, changeAddress, preferred, prepareTx(amounts, addresses), dynamicFeeBase, isNoPrivKey, coin);
            if (tx == null && preferred.size() < unspendTxs.size()) {
                tx = builder.buildTx(address, changeAddress, unspendTxs, prepareTx(amounts, addresses), dynamicFeeBase, isNoPrivKey, coin);
            }
            if (tx != null && TxBuilder.estimationTxSize(tx.getIns().size(), scriptPubKey, tx.getOuts(), address.isCompressed()) <= BitherjSettings.MAX_TX_SIZE) {
                txs.add(tx);
            } else if (tx != null) {
                mayMaxTxSize = true;
            }
        }

        if (txs.size() > 0) {
            return txs.get(0);
        } else if (mayMaxTxSize) {
            throw new TxBuilderException(TxBuilderException.ERR_REACH_MAX_TX_SIZE_LIMIT_CODE);
        } else {
            throw new TxBuilderException(TxBuilderException.ERR_TX_NOT_ENOUGH_FEE_CODE);
        }
    }

    public List<Tx> buildSplitCoinTx(Address address, String changeAddress, List<Long> amounts, List<String> addresses, SplitCoin splitCoin, boolean isNoPrivKey) throws TxBuilderException {
        Script scriptPubKey = null;
        if (address.isHDM()) {
            scriptPubKey = new Script(address.getPubKey());
        } else {
            scriptPubKey = ScriptBuilder.createOutputScript(address.address);
        }

        if (Utils.isEmpty(changeAddress)) {
            changeAddress = address.getAddress();
        }
        long value = 0;
        for (long amount : amounts) {
            value += amount;
        }
        List<Out> unspendOuts = AbstractDb.txProvider.getUnspentOutputByBlockNo(splitCoin.getForkBlockHeight(), address.getAddress());
        List<Tx> unspendTxs = AbstractDb.txProvider.getUnspendTxWithAddress(address.getAddress(), unspendOuts);
        List<Out> canSpendOuts = getCanSpendOuts(unspendTxs);
        List<Out> canNotSpendOuts = getCanNotSpendOuts(unspendTxs);
        if (value > getAmount(unspendOuts)) {
            throw new TxBuilderException.TxBuilderNotEnoughMoneyException(value - TxBuilder.getAmount(unspendOuts));
        } else if (value > getAmount(canSpendOuts)) {
            throw new TxBuilderException.TxBuilderWaitConfirmException(TxBuilder.getAmount(canNotSpendOuts));
        } else if (value == TxBuilder.getAmount(unspendOuts) && TxBuilder.getAmount(canNotSpendOuts) != 0) {
            // there is some unconfirm tx, it will not empty wallet
            throw new TxBuilderException.TxBuilderWaitConfirmException(TxBuilder.getAmount(canNotSpendOuts));
        }

        List<Tx> txs = getEmptyWalletTxs(address, changeAddress, unspendTxs, addresses, scriptPubKey, 1, splitCoin.getCoin(), isNoPrivKey);
        return validateSplitResult(txs, unspendTxs);
    }

    public List<Tx> buildBccTx(Address address, String changeAddress, List<Long> amounts, List<String> addresses, List<Out> unspendOuts) throws TxBuilderException {
        Script scriptPubKey = null;
        if (address.isHDM()) {
            scriptPubKey = new Script(address.getPubKey());
        } else {
            scriptPubKey = ScriptBuilder.createOutputScript(address.address);
        }

        if (Utils.isEmpty(changeAddress)) {
            changeAddress = address.getAddress();
        }
        long value = 0;
        for (long amount : amounts) {
            value += amount;
        }

        List<Tx> txs = getEmptyWalletBCCTxs(address, changeAddress, unspendOuts, addresses, scriptPubKey, 1);
        return validateSplitResult(txs, unspendOuts);
    }

    private static List<Tx> validateSplitResult(List<Tx> txs, List<?> inputs) throws TxBuilderException {
        if (txs == null || inputs.isEmpty()) throw new TxBuilderException();
        // Each split spends its own full input amount. An empty result means none covered the fee.
        if (txs.isEmpty()) {
            throw new TxBuilderException(TxBuilderException.ERR_TX_NOT_ENOUGH_FEE_CODE);
        }
        return txs;
    }

    private List<Tx> getEmptyWalletTxs(Address address, String changeAddress, List<Tx> unspendTxs, List<String> addresses, Script scriptPubKey, int splitNumber, Coin coin, boolean isNoPrivKey) {
        List<Tx> emptyWalletTxs = new ArrayList<Tx>();
        int count = (unspendTxs.size() % splitNumber == (splitNumber - 1) && splitNumber != 1) ? (unspendTxs.size() / splitNumber + 1) : unspendTxs.size() / splitNumber;
        for (int i = 0; i < splitNumber; i++) {
            int fromIndex = i * count;
            int toIndex = fromIndex + Math.min(count, unspendTxs.size() - fromIndex);
            List<Tx> txs = unspendTxs.subList(fromIndex, toIndex);
            List<Out> outs = TxBuilder.getUnspendOuts(txs);
            List<Long> amounts = Arrays.asList(TxBuilder.getAmount(outs));
            Tx emptyWalletTx = emptyWallet.buildTx(address, changeAddress, txs, prepareTx(amounts, addresses), null, isNoPrivKey, coin);
            if (emptyWalletTx != null && TxBuilder.estimationTxSize(emptyWalletTx.getIns().size(), scriptPubKey, emptyWalletTx.getOuts(), address.isCompressed()) <= BitherjSettings.MAX_TX_SIZE) {
                emptyWalletTx.setCoin(coin);
                emptyWalletTxs.add(emptyWalletTx);
            } else if (emptyWalletTx != null) {
                if (count == 1) {
                    return null;
                }
                return getEmptyWalletTxs(address, changeAddress, unspendTxs, addresses, scriptPubKey, splitNumber + 1, coin, isNoPrivKey);
            }
        }
        return emptyWalletTxs;
    }

    private List<Tx> getEmptyWalletBCCTxs(Address address, String changeAddress, List<Out> unspendOuts, List<String> addresses, Script scriptPubKey, int splitNumber) {
        List<Tx> emptyWalletTxs = new ArrayList<Tx>();
        int count = (unspendOuts.size() % splitNumber == (splitNumber - 1) && splitNumber != 1) ? (unspendOuts.size() / splitNumber + 1) : unspendOuts.size() / splitNumber;
        for (int i = 0; i < splitNumber; i++) {
            int fromIndex = i * count;
            int toIndex = fromIndex + Math.min(count, unspendOuts.size() - fromIndex);
            List<Out> outs = unspendOuts.subList(fromIndex, toIndex);
            List<Long> amounts = Arrays.asList(TxBuilder.getAmount(outs));
            Tx emptyWalletTx = emptyWallet.buildBCCTx(address, changeAddress, outs, prepareTx(amounts, addresses));
            if (emptyWalletTx != null && TxBuilder.estimationTxSize(emptyWalletTx.getIns().size(), scriptPubKey, emptyWalletTx.getOuts(), address.isCompressed()) <= BitherjSettings.MAX_TX_SIZE) {
                emptyWalletTx.setCoin(Coin.BCC);
                emptyWalletTxs.add(emptyWalletTx);
            } else if (emptyWalletTx != null) {
                if (count == 1) {
                    return null;
                }
                return getEmptyWalletBCCTxs(address, changeAddress, unspendOuts, addresses, scriptPubKey, splitNumber + 1);
            }
        }
        return emptyWalletTxs;
    }

    private static Tx validateSweep(Tx tx, Tx payment, Coin coin) throws TxBuilderException {
        if (tx == null) {
            throw new TxBuilderException(coin == Coin.BTC && payment.hasDustOut()
                    ? TxBuilderException.ERR_TX_DUST_OUT_CODE : TxBuilderException.ERR_TX_NOT_ENOUGH_FEE_CODE);
        }
        if (tx.getEstimationTxSize() > BitherjSettings.MAX_TX_SIZE) {
            throw new TxBuilderException(TxBuilderException.ERR_REACH_MAX_TX_SIZE_LIMIT_CODE);
        }
        if (coin == Coin.BTC && tx.hasDustOut()) {
            throw new TxBuilderException(TxBuilderException.ERR_TX_DUST_OUT_CODE);
        }
        return tx;
    }

    static Tx prepareTx(List<Long> amounts, List<String> addresses) {
        Tx tx = new Tx();
        for (int i = 0; i < amounts.size(); i++) {
            tx.addOutput(amounts.get(i), addresses.get(i));
        }
        return tx;
    }

    static int estimationTxSize(List<Out> selectUnspentOuts, int outCount) {
        int p2shCount = 0;
        for (Out out : selectUnspentOuts) {
            if (new Script(out.getOutScript()).isPayToScriptHash()) p2shCount++;
        }
        return estimationTxSize(selectUnspentOuts.size(), p2shCount, outCount);
    }

    static int estimationTxSize(int inCount, int p2shCount, int outCount) {
        int size = 10 + 149 * inCount + 24 * p2shCount + 34 * outCount;
        if (p2shCount > 0) {
            int baseTxSize = size - (Script.SIG_SIZE + 33) * p2shCount;
            int weight = baseTxSize * 3 + size;
            return Math.round(weight / 4.0f);
        } else {
            return size;
        }
    }

    static int estimationTxSize(int inCount, Script scriptPubKey, List<Out> outs, boolean isCompressed) {
        int size;
        Script redeemScript = null;
        if (scriptPubKey.isMultiSigRedeem()) {
            size = 10;
            redeemScript = scriptPubKey;
            scriptPubKey = ScriptBuilder.createP2SHOutputScript(redeemScript);
        } else {
            size = 8 + VarInt.sizeOf(inCount) + VarInt.sizeOf(outs.size());
        }

        int sigScriptSize = scriptPubKey.getNumberOfBytesRequiredToSpend(isCompressed, redeemScript);
        size += inCount * (32 + 4 + 1 + sigScriptSize + 4);

        for (Out out : outs) {
            size += 8 + 1 + out.getOutScript().length;
        }
        return size;
    }

    static boolean needMinFee(List<Out> amounts) {
        // note: for now must require fee because zero fee maybe cause the tx confirmed in long time
        return true;
    }

    static long getAmount(List<Out> outs) {
        long amount = 0;
        for (Out out : outs) {
            amount += out.getOutValue();
        }
        return amount;
    }

    static long getCoinDepth(List<Out> outs) {
        long coinDepth = 0;
        for (Out out : outs) {
            coinDepth += BlockChain.getInstance().lastBlock.getBlockNo() * out.getOutValue() - out.getCoinDepth() + out.getOutValue();
        }
        return coinDepth;
    }

    static List<Out> getUnspendOuts(List<Tx> txs) {
        List<Out> result = new ArrayList<Out>();
        for (Tx tx : txs) {
            result.add(tx.getOuts().get(0));
        }
        return result;
    }

    static List<Out> getCanSpendOuts(List<Tx> txs) {
        List<Out> result = new ArrayList<Out>();
        for (Tx tx : txs) {
//            if (tx.getBlockNo() != Tx.TX_UNCONFIRMED || tx.getSource() == Tx.SourceType.self.getValue()) {
            result.add(tx.getOuts().get(0));
//            }
        }
        return result;
    }

    static List<Out> getCanNotSpendOuts(List<Tx> txs) {
        List<Out> result = new ArrayList<Out>();
//        for (Tx tx : txs) {
//            if (tx.getBlockNo() == Tx.TX_UNCONFIRMED && tx.getSource() == Tx.SourceType.network.getValue()) {
//                result.add(tx.getOuts().get(0));
//            }
//        }
        return result;
    }
}

interface TxBuilderProtocol {
    public Tx buildTx(Address address, String changeAddress, List<Tx> unspendTxs, Tx tx, Long dynamicFeeBase, boolean isNoPrivKey, Coin... coin) throws TxBuilderException;

    public Tx buildBCCTx(Address address, String changeAddress, List<Out> unspendOuts, Tx tx, Coin... coin);

    public Tx buildTx(String changeAddress, List<Out> unspendOuts, Tx tx, Long dynamicFeeBase, boolean isNoPrivKey, Coin... coin) throws TxBuilderException;
}

class TxBuilderEmptyWallet implements TxBuilderProtocol {
    private static boolean deductFee(Tx tx, long fees, boolean isNoPrivKey, Coin[] coin) {
        // A BTC rate can round down to zero before the wallet minimum is applied.
        if (fees == 0 && coin != null && coin.length > 0 && coin[0] != Coin.BTC) return true;
        long fee = MinerFeeUtils.getFinalMinerFee(fees, isNoPrivKey);
        Out last = tx.getOuts().get(tx.getOuts().size() - 1);
        if (last.getOutValue() <= fee) return false;
        last.setOutValue(last.getOutValue() - fee);
        return true;
    }

    public Tx buildTx(Address address, String changeAddress, List<Tx> unspendTxs, Tx tx, Long dynamicFeeBase, boolean isNoPrivKey, Coin... coin) {
        Script scriptPubKey = null;
        if (address.isHDM()) {
            scriptPubKey = new Script(address.getPubKey());
        } else {
            scriptPubKey = ScriptBuilder.createOutputScript(address.address);
        }

        List<Out> outs = TxBuilder.getCanSpendOuts(unspendTxs);
        List<Out> unspendOuts = TxBuilder.getUnspendOuts(unspendTxs);

        long value = 0;
        for (Out out : tx.getOuts()) {
            value += out.getOutValue();
        }
        boolean needMinFee = TxBuilder.needMinFee(tx.getOuts());

        if (value != TxBuilder.getAmount(unspendOuts) || value != TxBuilder.getAmount(outs)) {
            return null;
        }

        long fees = 0;
        if (needMinFee) {
            if (coin != null && coin.length > 0) {
                if (coin[0] == Coin.BTC && dynamicFeeBase != null) {
                    fees = dynamicFeeBase;
                } else {
                    fees = coin[0].getSplitNormalFee();
                }
            } else {
                if (dynamicFeeBase != null) {
                    fees = dynamicFeeBase;
                } else {
                    fees = Utils.getFeeBase();
                }
            }
        } else {
            // no fee logic
            int s = TxBuilder.estimationTxSize(outs.size(), scriptPubKey, tx.getOuts(), address.isCompressed());
            if (TxBuilder.getCoinDepth(outs) <= TxBuilder.TX_FREE_MIN_PRIORITY * s) {
                fees = Utils.getFeeBase();
            }
        }
        int size = TxBuilder.estimationTxSize(outs.size(), scriptPubKey, tx.getOuts(), address.isCompressed());
        tx.setEstimationTxSize(size);
        fees = Math.round(size * fees / 1000.0);

        if (!deductFee(tx, fees, isNoPrivKey, coin)) return null;
        for (Out out : outs) {
            tx.addInput(out);
        }

        tx.setSource(Tx.SourceType.self.getValue());
        return tx;
    }

    public Tx buildBCCTx(Address address, String changeAddress, List<Out> unspendOuts, Tx tx, Coin... coin) {
        Script scriptPubKey = null;
        if (address.isHDM()) {
            scriptPubKey = new Script(address.getPubKey());
        } else {
            scriptPubKey = ScriptBuilder.createOutputScript(address.address);
        }

        List<Out> outs = unspendOuts;

        long value = 0;
        for (Out out : tx.getOuts()) {
            value += out.getOutValue();
        }
        boolean needMinFee = TxBuilder.needMinFee(tx.getOuts());

        if (value != TxBuilder.getAmount(unspendOuts) || value != TxBuilder.getAmount(outs)) {
            return null;
        }

        long fees = 0;
        if (needMinFee) {
            if (coin != null && coin.length > 0) {
                fees = coin[0].getSplitNormalFee();
            } else {
                fees = Utils.getFeeBase();
            }
        } else {
            // no fee logic
            int s = TxBuilder.estimationTxSize(outs.size(), scriptPubKey, tx.getOuts(), address.isCompressed());
            if (TxBuilder.getCoinDepth(outs) <= TxBuilder.TX_FREE_MIN_PRIORITY * s) {
                fees = Utils.getFeeBase();
            }
        }
        int size = TxBuilder.estimationTxSize(outs.size(), scriptPubKey, tx.getOuts(), address.isCompressed());
        fees = Math.round(size * fees / 1000.0);

        // note : like bitcoinj, empty wallet will not check min output
        if (fees > 0) {
            fees = MinerFeeUtils.getFinalMinerFee(fees, address.hasPrivKey());
            Out lastOut = tx.getOuts().get(tx.getOuts().size() - 1);
            if (lastOut.getOutValue() > fees) {
                lastOut.setOutValue(lastOut.getOutValue() - fees);
            } else {
                return null;
            }
        }
        for (Out out : outs) {
            tx.addInput(out);
        }

        tx.setSource(Tx.SourceType.self.getValue());
        return tx;
    }

    public Tx buildTx(String changeAddress, List<Out> unspendOuts, Tx tx, Long dynamicFeeBase, boolean isNoPrivKey, Coin... coin) {
        List<Out> outs = unspendOuts;

        long value = 0;
        for (Out out : tx.getOuts()) {
            value += out.getOutValue();
        }
        boolean needMinFee = TxBuilder.needMinFee(tx.getOuts());

        if (value != TxBuilder.getAmount(unspendOuts) || value != TxBuilder.getAmount(outs)) {
            return null;
        }

        long fees = 0;
        if (needMinFee) {
            if (coin != null && coin.length > 0) {
                if (coin[0] == Coin.BTC && dynamicFeeBase != null) {
                    fees = dynamicFeeBase;
                } else {
                    fees = coin[0].getSplitNormalFee();
                }
            } else {
                if (dynamicFeeBase != null) {
                    fees = dynamicFeeBase;
                } else {
                    fees = Utils.getFeeBase();
                }
            }
        } else {
            // no fee logic
            int s = TxBuilder.estimationTxSize(outs, tx.getOuts().size());
            if (TxBuilder.getCoinDepth(outs) <= TxBuilder.TX_FREE_MIN_PRIORITY * s) {
                fees = Utils.getFeeBase();
            }
        }
        int size = TxBuilder.estimationTxSize(outs, tx.getOuts().size());
        tx.setEstimationTxSize(size);
        fees = Math.round(size * fees / 1000.0);

        if (!deductFee(tx, fees, isNoPrivKey, coin)) return null;
        for (Out out : outs) {
            tx.addInput(out);
        }

        tx.setSource(Tx.SourceType.self.getValue());
        return tx;
    }
}

class TxBuilderDefault implements TxBuilderProtocol {
    private static void sortByCoinDepth(List<Out> outs) {
        final Block tip = outs.size() > 1 && AbstractDb.blockProvider != null
                ? BlockChain.getInstance().getLastBlock() : null;
        Collections.sort(outs, new Comparator<Out>() {
            public int compare(Out out1, Out out2) {
                long coinDepth1 = tip == null ? 0 : tip.getBlockNo() * out1.getOutValue() - out1.getCoinDepth() + out1.getOutValue();
                long coinDepth2 = tip == null ? 0 : tip.getBlockNo() * out2.getOutValue() - out2.getCoinDepth() + out2.getOutValue();
                if (coinDepth1 != coinDepth2) {
                    // Match iOS uint64_t ordering even when a large input sets the sign bit.
                    return UnsignedLongs.compare(coinDepth2, coinDepth1);
                } else if (out1.getOutValue() != out2.getOutValue()) {
                    if (out2.getOutValue() > out1.getOutValue())
                        return 1;
                    else
                        return -1;
                } else {
                    BigInteger hash1 = new BigInteger(1, out1.getTxHash());
                    BigInteger hash2 = new BigInteger(1, out2.getTxHash());
                    int result = hash1.compareTo(hash2);
                    if (result != 0) {
                        return result;
                    } else {
                        return out1.getOutSn() - out2.getOutSn();
                    }
                }
            }
        });
    }

    public Tx buildTx(Address address, String changeAddress, List<Tx> unspendTxs, Tx tx, Long dynamicFeeBase, boolean isNoPrivKey, Coin... coin) throws TxBuilderException {
        boolean isCompressed = address.isCompressed();
        Script scriptPubKey = null;
        if (address.isHDM()) {
            scriptPubKey = new Script(address.getPubKey());
        } else {
            scriptPubKey = ScriptBuilder.createOutputScript(address.address);
        }

        List<Out> outs = TxBuilder.getUnspendOuts(unspendTxs);
        sortByCoinDepth(outs);
        if (!address.isHDM() && (coin.length == 0 || coin[0] == Coin.BTC)) {
            return buildFixedPayment(tx, outs, changeAddress, dynamicFeeBase, isNoPrivKey, scriptPubKey, isCompressed, 0);
        }

        long additionalValueForNextCategory = 0;
        List<Out> selection3 = null;
        List<Out> selection2 = null;
        Out selection2Change = null;
        List<Out> selection1 = null;
        Out selection1Change = null;

        int lastCalculatedSize = 0;
        long valueNeeded;
        long value = 0;
        for (Out out : tx.getOuts()) {
            value += out.getOutValue();
        }

        boolean needAtLeastReferenceFee = TxBuilder.needMinFee(tx.getOuts());

        List<Out> bestCoinSelection = null;
        Out bestChangeOutput = null;
        long feeBase = dynamicFeeBase != null ? dynamicFeeBase : Utils.getFeeBase();
        while (true) {
            long fees = 0;

            if (lastCalculatedSize > 0) {
                tx.setEstimationTxSize(lastCalculatedSize);
                fees += Math.round(lastCalculatedSize * feeBase / 1000.0);
            }

            fees = MinerFeeUtils.getFinalMinerFee(fees, isNoPrivKey);

            valueNeeded = value + fees;

            if (additionalValueForNextCategory > 0)
                valueNeeded += additionalValueForNextCategory;

            long additionalValueSelected = additionalValueForNextCategory;

            List<Out> selectedOuts = this.selectOuts(outs, valueNeeded);

            if (TxBuilder.getAmount(selectedOuts) < valueNeeded)
                break;

            // no fee logic
            if (!needAtLeastReferenceFee) {
                long total = TxBuilder.getAmount(selectedOuts);
                if (total - value < Utils.CENT && total - value >= feeBase) {
                    needAtLeastReferenceFee = true;
                    continue;
                }
                int s = TxBuilder.estimationTxSize(selectedOuts.size(), scriptPubKey, tx.getOuts(), isCompressed);
                if (total - value > Utils.CENT)
                    s += 34;
                if (TxBuilder.getCoinDepth(selectedOuts) <= TxBuilder.TX_FREE_MIN_PRIORITY * s) {
                    needAtLeastReferenceFee = true;
                    continue;
                }
            }

            boolean eitherCategory2Or3 = false;
            boolean isCategory3 = false;

            long change = TxBuilder.getAmount(selectedOuts) - valueNeeded;
            if (additionalValueSelected > 0)
                change += additionalValueSelected;

            int size = 0;
            Out changeOutput = null;
            if (change > 0) {
                changeOutput = new Out();
                changeOutput.setOutValue(change);
                changeOutput.setOutAddress(changeAddress);
                // If the change output would result in this transaction being rejected as dust, just drop the change and make it a fee
                if (BitherjSettings.ensureMinRequiredFee && Tx.MIN_NONDUST_OUTPUT >= change) {
                    // This solution definitely fits in category 3
                    isCategory3 = true;
                    additionalValueForNextCategory = feeBase + Tx.MIN_NONDUST_OUTPUT + 1;
                } else {
                    size += 34;
                    // This solution is either category 1 or 2
                    if (!eitherCategory2Or3) // must be category 1
                        additionalValueForNextCategory = 0;
                }
            } else {
                if (eitherCategory2Or3) {
                    // This solution definitely fits in category 3 (we threw away change because it was smaller than MIN_TX_FEE)
                    isCategory3 = true;
                    additionalValueForNextCategory = feeBase + 1;
                }
            }
            size += TxBuilder.estimationTxSize(selectedOuts.size(), scriptPubKey, tx.getOuts(), isCompressed);
            if (size > lastCalculatedSize && feeBase > 0) {
                lastCalculatedSize = size;
                // We need more fees anyway, just try again with the same additional value
                additionalValueForNextCategory = additionalValueSelected;
                continue;
            }

            if (isCategory3) {
                if (selection3 == null)
                    selection3 = selectedOuts;
            } else if (eitherCategory2Or3) {
                // If we are in selection2, we will require at least CENT additional. If we do that, there is no way
                // we can end up back here because CENT additional will always get us to 1
                if (selection2 != null) {
                    long oldFee = TxBuilder.getAmount(selection2) - selection2Change.getOutValue() - value;
                    long newFee = TxBuilder.getAmount(selectedOuts) - changeOutput.getOutValue() - value;
                    if (newFee <= oldFee) {
                        selection2 = selectedOuts;
                        selection2Change = changeOutput;
                    }
                } else {
                    selection2 = selectedOuts;
                    selection2Change = changeOutput;
                }
            } else {
                // Once we get a category 1 (change kept), we should break out of the loop because we can't do better
                if (selection1 != null) {
                    long oldFee = TxBuilder.getAmount(selection1) - value;
                    if (selection1Change != null) {
                        oldFee -= selection1Change.getOutValue();
                    }
                    long newFee = TxBuilder.getAmount(selectedOuts) - value;
                    if (changeOutput != null) {
                        newFee -= changeOutput.getOutValue();
                    }
                    if (newFee <= oldFee) {
                        selection1 = selectedOuts;
                        selection1Change = changeOutput;
                    }
                } else {
                    selection1 = selectedOuts;
                    selection1Change = changeOutput;
                }
            }

            if (additionalValueForNextCategory > 0) {
                continue;
            }
            break;
        }

        if (selection3 == null && selection2 == null && selection1 == null) {
//            DDLogDebug(@"%@ did not calculate valid tx", address);
            return null;
        }

        long lowestFee = 0;

        if (selection1 != null) {
            if (selection1Change != null)
                lowestFee = TxBuilder.getAmount(selection1) - selection1Change.getOutValue() - value;
            else
                lowestFee = TxBuilder.getAmount(selection1) - value;
            bestCoinSelection = selection1;
            bestChangeOutput = selection1Change;
        }

        if (selection2 != null) {
            long fee = TxBuilder.getAmount(selection2) - selection2Change.getOutValue() - value;
            if (lowestFee == 0 || fee < lowestFee) {
                lowestFee = fee;
                bestCoinSelection = selection2;
                bestChangeOutput = selection2Change;
            }
        }

        if (selection3 != null) {
            if (lowestFee == 0 || TxBuilder.getAmount(selection3) - value < lowestFee) {
                bestCoinSelection = selection3;
                bestChangeOutput = null;
            }
        }

        if (bestChangeOutput != null) {
            tx.addOutput(bestChangeOutput.getOutValue(), bestChangeOutput.getOutAddress());
        }

        for (Out out : bestCoinSelection) {
            tx.addInput(out);
        }

        tx.setSource(Tx.SourceType.self.getValue());
        return tx;
    }

    public Tx buildBCCTx(Address address, String changeAddress, List<Out> unspendOuts, Tx tx, Coin... coin) {
        return null;
    }

    public Tx buildTx(String changeAddress, List<Out> unspendOuts, Tx tx, Long dynamicFeeBase, boolean isNoPrivKey, Coin... coin) throws TxBuilderException {
        List<Out> outs = new ArrayList<>(unspendOuts);
        sortByCoinDepth(outs);
        // The HD limit counts all candidates, including receipts not needed to fund the payment.
        int limitSize = TxBuilder.estimationTxSize(outs, tx.getOuts().size());
        List<Out> preferred = new ArrayList<>();
        for (Out out : outs) {
            if (!out.isPendingReceipt()) preferred.add(out);
        }
        if (preferred.size() < outs.size() && TxBuilder.getAmount(preferred) > TxBuilder.getAmount(tx.getOuts())) {
            Tx result = buildFixedPayment(tx, preferred, changeAddress, dynamicFeeBase, isNoPrivKey, null, true, limitSize);
            if (result != null) return result;
        }
        return buildFixedPayment(tx, outs, changeAddress, dynamicFeeBase, isNoPrivKey, null, true, limitSize);
    }

    // A selection describes a range in the coin-depth ordering. Price both output counts
    // before adding another input, and keep the size of the transaction we actually build.
    private static final class PaymentSelection {
        int start, count, size;
        long change, fee = Long.MAX_VALUE;
        boolean missingChange, tooLarge;
        final int changeBytes, hdLimitSize;
        final long rate;
        final boolean monitored, canChange;

        PaymentSelection(int outputs, int hdLimitSize, long rate, boolean monitored, String changeAddress) {
            changeBytes = 34 + VarInt.sizeOf(outputs + 1) - VarInt.sizeOf(outputs);
            this.hdLimitSize = hdLimitSize;
            this.rate = rate;
            this.monitored = monitored;
            canChange = !Utils.isEmpty(changeAddress) && Utils.validBicoinAddress(changeAddress);
        }

        void consider(int offset, int inputs, long available, int noChangeSize) {
            long minimum = requiredFee(noChangeSize, rate);
            if (available < minimum || minimum >= fee) return;

            int changeSize = noChangeSize + changeBytes;
            long withChange = requiredFee(changeSize, rate);
            long changeFee = withChange > available ? Long.MAX_VALUE
                    : MinerFeeUtils.getFinalMinerFee(withChange, monitored);
            boolean returnsChange = available > changeFee && available - changeFee > Tx.MIN_NONDUST_OUTPUT;
            if (returnsChange) {
                // A later single input must first qualify without change.
                if (offset != 0) return;
            } else if (available < MinerFeeUtils.getFinalMinerFee(minimum, monitored)) {
                return;
            } else if (withChange <= available &&
                    Math.max(changeSize, hdLimitSize + 34) <= BitherjSettings.MAX_TX_SIZE) {
                // Try legacy rounding before folding the entire remainder into the fee.
                long rounded = (changeSize * rate + 500) / 1000;
                if (rounded < withChange) {
                    changeFee = MinerFeeUtils.getFinalMinerFee(rounded, monitored);
                    returnsChange = changeFee < available - Tx.MIN_NONDUST_OUTPUT;
                }
            }
            // Change restored by rounding also needs a verified destination.
            if (returnsChange && !canChange) {
                missingChange = true;
                return;
            }

            // Without change the whole remainder is the fee. A short fee field cannot be an address.
            long actualFee = returnsChange ? changeFee : available;
            if (actualFee >= fee) return;
            int candidateSize = noChangeSize + (returnsChange ? changeBytes : 0);
            if (Math.max(candidateSize, hdLimitSize + (returnsChange ? 34 : 0)) > BitherjSettings.MAX_TX_SIZE) {
                tooLarge = true;
                return;
            }
            start = offset;
            count = inputs;
            size = candidateSize;
            fee = actualFee;
            change = available - actualFee;
        }

        private static long requiredFee(int size, long rate) {
            // Round up fractional satoshis so the estimated rate never falls below the request.
            if (rate > (Long.MAX_VALUE - 999) / size) return Long.MAX_VALUE;
            return Math.max(Tx.MIN_NONDUST_OUTPUT, (size * rate + 999) / 1000);
        }
    }

    private static Tx buildFixedPayment(Tx tx, List<Out> outs, String changeAddress, Long dynamicFeeBase,
                                        boolean monitored, Script script, boolean compressed, int hdLimitSize) throws TxBuilderException {
        long rate = dynamicFeeBase != null ? dynamicFeeBase : Utils.getFeeBase();
        long value = TxBuilder.getAmount(tx.getOuts());
        PaymentSelection best = new PaymentSelection(tx.getOuts().size(), hdLimitSize, rate, monitored, changeAddress);
        long total = 0;
        int segwit = 0;
        for (int i = 0; i < outs.size(); i++) {
            Out out = outs.get(i);
            total += out.getOutValue();
            if (script == null && new Script(out.getOutScript()).isPayToScriptHash()) segwit++;
            if (total - value < Tx.MIN_NONDUST_OUTPUT) continue;
            int size = paymentSize(tx, script, compressed, i + 1, segwit);
            if (PaymentSelection.requiredFee(size, rate) >= best.fee) break;
            best.consider(0, i + 1, total - value, size);
            if (best.change > 0 || best.missingChange || best.tooLarge) break;
        }

        // A later input (in particular a SegWit input) may pay on its own for less.
        for (int i = 1; i < outs.size(); i++) {
            Out out = outs.get(i);
            long available = out.getOutValue() - value;
            if (available < Tx.MIN_NONDUST_OUTPUT || available >= best.fee) continue;
            int witness = script == null && new Script(out.getOutScript()).isPayToScriptHash() ? 1 : 0;
            int size = paymentSize(tx, script, compressed, 1, witness);
            best.consider(i, 1, available, size);
        }

        if (best.count == 0) {
            if (best.missingChange) throw new TxBuilderException();
            if (best.tooLarge) throw new TxBuilderException(TxBuilderException.ERR_REACH_MAX_TX_SIZE_LIMIT_CODE);
            return null;
        }
        if (best.change > 0) tx.addOutput(best.change, changeAddress);
        for (int i = 0; i < best.count; i++) tx.addInput(outs.get(best.start + i));
        tx.setEstimationTxSize(best.size);
        tx.setSource(Tx.SourceType.self.getValue());
        return tx;
    }

    private static int paymentSize(Tx tx, Script script, boolean compressed, int count, int segwit) {
        if (script != null) return TxBuilder.estimationTxSize(count, script, tx.getOuts(), compressed);
        int outputs = tx.getOuts().size();
        return TxBuilder.estimationTxSize(count, segwit, outputs)
                + VarInt.sizeOf(count) + VarInt.sizeOf(outputs) - 2;
    }

    private List<Out> selectOuts(List<Out> outs, long amount) {
        List<Out> result = new ArrayList<Out>();
        long sum = 0;
        for (Out out : outs) {
            sum += out.getOutValue();
            result.add(out);
            if (sum >= amount) {
                break;
            }
        }
        return result;
    }
}
