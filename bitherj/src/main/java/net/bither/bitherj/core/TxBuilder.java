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

import net.bither.bitherj.BitherjSettings;
import net.bither.bitherj.db.AbstractDb;
import net.bither.bitherj.exception.TxBuilderException;
import net.bither.bitherj.script.Script;
import net.bither.bitherj.script.ScriptBuilder;
import net.bither.bitherj.utils.MinerFeeUtils;
import net.bither.bitherj.utils.Utils;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

public class TxBuilder {
    private static TxBuilder uniqueInstance = new TxBuilder();
    protected static long TX_FREE_MIN_PRIORITY = 57600000l;
    private static final int TX_OVERHEAD = 10;

    private TxBuilderProtocol emptyWallet = new TxBuilderEmptyWallet();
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

        long feeBase = dynamicFeeBase != null ? dynamicFeeBase : Utils.getFeeBase();
        List<Out> inputs = new ArrayList<>(unspendOuts.size());
        for (Out out : unspendOuts) {
            if (out.getOutValue() == Tx.MIN_NONDUST_OUTPUT && costsMoreThanMinimum(
                    estimationTxSize(Collections.singletonList(out), 0), feeBase)) continue;
            inputs.add(out);
        }
        Tx emptyWalletTx = value == balance ? emptyWallet.buildTx(changeAddress, inputs,
                prepareSweep(amounts, addresses, balance - getAmount(inputs)), feeBase, isNoPrivKey) : null;
        if (emptyWalletTx != null && TxBuilder.estimationTxSize(inputs, emptyWalletTx.getOuts().size()) <= BitherjSettings.MAX_TX_SIZE) {
            return validateSweep(emptyWalletTx, inputs.size() < unspendOuts.size());
        } else if (emptyWalletTx != null) {
            throw new TxBuilderException(TxBuilderException.ERR_REACH_MAX_TX_SIZE_LIMIT_CODE);
        }

        for (long amount : amounts) {
            if (amount < Tx.MIN_NONDUST_OUTPUT) {
                throw new TxBuilderException(TxBuilderException.ERR_TX_DUST_OUT_CODE);
            }
        }

        boolean mayMaxTxSize = false;
        List<Tx> txs = new ArrayList<Tx>();
        for (TxBuilderProtocol builder : this.txBuilders) {
            Tx tx = builder.buildTx(changeAddress, inputs, prepareTx(amounts, addresses), feeBase, isNoPrivKey);
            // note: need all unspent out is pay-to-pubkey-hash
            if (tx != null && TxBuilder.estimationTxSize(inputs, tx.getOuts().size()) <= BitherjSettings.MAX_TX_SIZE) {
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
            throw new TxBuilderException();
        }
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
        if (emptyWalletTxs == null || emptyWalletTxs.size() == 0) {
            throw new TxBuilderException();
        }
        return emptyWalletTxs;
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
        List<Out> canSpendOuts = getCanSpendOuts(unspendTxs);
        List<Out> canNotSpendOuts = getCanNotSpendOuts(unspendTxs);
        long balance = getAmount(unspendOuts);
        if (value > balance) {
            throw new TxBuilderException.TxBuilderNotEnoughMoneyException(value - balance);
        } else if (value > getAmount(canSpendOuts)) {
            throw new TxBuilderException.TxBuilderWaitConfirmException(TxBuilder.getAmount(canNotSpendOuts));
        } else if (value == balance && TxBuilder.getAmount(canNotSpendOuts) != 0) {
            // there is some unconfirm tx, it will not empty wallet
            throw new TxBuilderException.TxBuilderWaitConfirmException(TxBuilder.getAmount(canNotSpendOuts));
        }

        long skipped = 0;
        if (coin == Coin.BTC) {
            if (dynamicFeeBase == null) dynamicFeeBase = Utils.getFeeBase();
            List<Tx> inputs = new ArrayList<>(unspendTxs.size());
            for (Tx tx : unspendTxs) {
                if (tx.getOuts().get(0).getOutValue() == Tx.MIN_NONDUST_OUTPUT && costsMoreThanMinimum(
                        estimationTxSize(1, scriptPubKey, Collections.<Out>emptyList(), address.isCompressed()), dynamicFeeBase)) {
                    skipped += Tx.MIN_NONDUST_OUTPUT;
                } else {
                    inputs.add(tx);
                }
            }
            unspendTxs = inputs;
        }
        Tx emptyWalletTx = value == balance ? emptyWallet.buildTx(address, changeAddress, unspendTxs,
                prepareSweep(amounts, addresses, skipped), dynamicFeeBase, isNoPrivKey) : null;
        if (emptyWalletTx != null && TxBuilder.estimationTxSize(emptyWalletTx.getIns().size(), scriptPubKey, emptyWalletTx.getOuts(), address.isCompressed()) <= BitherjSettings.MAX_TX_SIZE) {
            return validateSweep(emptyWalletTx, skipped > 0);
        } else if (emptyWalletTx != null) {
            throw new TxBuilderException(TxBuilderException.ERR_REACH_MAX_TX_SIZE_LIMIT_CODE);
        }

        for (long amount : amounts) {
            if (amount < Tx.MIN_NONDUST_OUTPUT) {
                throw new TxBuilderException(TxBuilderException.ERR_TX_DUST_OUT_CODE);
            }
        }

        boolean mayMaxTxSize = false;
        List<Tx> txs = new ArrayList<Tx>();
        for (TxBuilderProtocol builder : this.txBuilders) {
            Tx tx = builder.buildTx(address, changeAddress, unspendTxs, prepareTx(amounts, addresses), dynamicFeeBase, isNoPrivKey);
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
            throw new TxBuilderException();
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
        if (txs == null || txs.size() == 0) {
            throw new TxBuilderException();
        }
        return txs;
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
        if (txs == null || txs.size() == 0) {
            throw new TxBuilderException();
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

    private static boolean costsMoreThanMinimum(int oneInputSize, long feeBase) {
        return Math.round((oneInputSize - TX_OVERHEAD) * feeBase / 1000.0) > Tx.MIN_NONDUST_OUTPUT;
    }

    // Only a request for the original full balance may reduce a recipient's amount.
    private static Tx prepareSweep(List<Long> amounts, List<String> addresses, long skipped) throws TxBuilderException {
        Tx tx = prepareTx(amounts, addresses);
        if (skipped > 0) {
            Out last = tx.getOuts().get(tx.getOuts().size() - 1);
            if (last.getOutValue() <= skipped) throw new TxBuilderException();
            last.setOutValue(last.getOutValue() - skipped);
        }
        return tx;
    }

    private static Tx validateSweep(Tx tx, boolean skippedInputs) throws TxBuilderException {
        if (skippedInputs && tx.hasDustOut()) {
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
        int size = TX_OVERHEAD;
        int p2shCount = 0;
        for (Out out : selectUnspentOuts) {
            size += 149;
            Script scriptPubKey = new Script(out.getOutScript());
            if (scriptPubKey.isPayToScriptHash()) {
                size += 24;
                p2shCount += 1;
            }
        }
        size += 34 * outCount;
        if (p2shCount > 0) {
            int baseTxSize = size - (Script.SIG_SIZE + 33) * p2shCount;
            int weight = baseTxSize * 3 + size;
            return Math.round(weight / 4.0f);
        } else {
            return size;
        }
    }

    static int estimationTxSize(int inCount, Script scriptPubKey, List<Out> outs, boolean isCompressed) {
        int size = TX_OVERHEAD;

        Script redeemScript = null;
        if (scriptPubKey.isMultiSigRedeem()) {
            redeemScript = scriptPubKey;
            scriptPubKey = ScriptBuilder.createP2SHOutputScript(redeemScript);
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
    public Tx buildTx(Address address, String changeAddress, List<Tx> unspendTxs, Tx tx, Long dynamicFeeBase, boolean isNoPrivKey, Coin... coin);

    public Tx buildBCCTx(Address address, String changeAddress, List<Out> unspendOuts, Tx tx, Coin... coin);

    public Tx buildTx(String changeAddress, List<Out> unspendOuts, Tx tx, Long dynamicFeeBase, boolean isNoPrivKey, Coin... coin);
}

class TxBuilderEmptyWallet implements TxBuilderProtocol {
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

        // note : like bitcoinj, empty wallet will not check min output
        if (fees > 0) {
            fees = MinerFeeUtils.getFinalMinerFee(fees, isNoPrivKey);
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

        // note : like bitcoinj, empty wallet will not check min output
        if (fees > 0) {
            fees = MinerFeeUtils.getFinalMinerFee(fees, isNoPrivKey);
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
}

class TxBuilderDefault implements TxBuilderProtocol {
    public Tx buildTx(Address address, String changeAddress, List<Tx> unspendTxs, Tx tx, Long dynamicFeeBase, boolean isNoPrivKey, Coin... coin) {
        boolean isCompressed = address.isCompressed();
        Script scriptPubKey = null;
        if (address.isHDM()) {
            scriptPubKey = new Script(address.getPubKey());
        } else {
            scriptPubKey = ScriptBuilder.createOutputScript(address.address);
        }

        List<Out> outs = TxBuilder.getUnspendOuts(unspendTxs);

        Collections.sort(outs, new Comparator<Out>() {
            public int compare(Out out1, Out out2) {
                int depth1 = 0;
                int depth2 = 0;
                long coinDepth1 = BlockChain.getInstance().lastBlock.getBlockNo() * out1.getOutValue() - out1.getCoinDepth() + out1.getOutValue();
                long coinDepth2 = BlockChain.getInstance().lastBlock.getBlockNo() * out2.getOutValue() - out2.getCoinDepth() + out2.getOutValue();
                if (coinDepth1 != coinDepth2) {
                    if (coinDepth2 > coinDepth1)
                        return 1;
                    else
                        return -1;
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

    public Tx buildTx(String changeAddress, List<Out> unspendOuts, Tx tx, Long dynamicFeeBase, boolean isNoPrivKey, Coin... coin) {
        List<Out> outs = unspendOuts;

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
                int s = TxBuilder.estimationTxSize(selectedOuts, tx.getOuts().size());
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
            size += TxBuilder.estimationTxSize(selectedOuts, tx.getOuts().size());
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
