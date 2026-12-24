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

import net.bither.bitherj.AbstractApp;
import net.bither.bitherj.crypto.ECKey;
import net.bither.bitherj.crypto.EncryptedData;
import net.bither.bitherj.crypto.KeyCrypterException;
import net.bither.bitherj.crypto.TransactionSignature;
import net.bither.bitherj.crypto.hd.DeterministicKey;
import net.bither.bitherj.crypto.hd.HDDerivationException;
import net.bither.bitherj.crypto.hd.HDKeyDerivation;
import net.bither.bitherj.crypto.mnemonic.EncryptionException;
import net.bither.bitherj.crypto.mnemonic.MnemonicCode;
import net.bither.bitherj.crypto.mnemonic.MnemonicException;
import net.bither.bitherj.db.AbstractDb;
import net.bither.bitherj.db.IHDAccountAddressProvider;
import net.bither.bitherj.db.IHDAccountProvider;
import net.bither.bitherj.exception.PasswordException;
import net.bither.bitherj.exception.TxBuilderException;
import net.bither.bitherj.script.ScriptBuilder;
import net.bither.bitherj.utils.PrivateKeyUtil;
import net.bither.bitherj.utils.Utils;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static net.bither.bitherj.core.AbstractHD.getPurposePathLevel;
import static net.bither.bitherj.utils.HDAccountUtils.getRedeemScript;
import static net.bither.bitherj.utils.HDAccountUtils.getSign;
import static net.bither.bitherj.utils.HDAccountUtils.getWitness;

public class HDAccount extends Address {
    public static final String HDAccountPlaceHolder = "HDAccount";
    public static final String HDAccountMonitoredPlaceHolder = "HDAccountMonitored";
    public static final int MaxUnusedNewAddressCount = 20;

    public interface HDAccountGenerationDelegate {
        void onHDAccountGenerationProgress(double progress);
    }

    private static final double GenerationPreStartProgress = 0.01;

    private static final int LOOK_AHEAD_SIZE = 100;

    private long balance = 0;

    protected transient byte[] mnemonicSeed;
    protected transient byte[] hdSeed;
    protected int hdSeedId = -1;
    protected boolean isFromXRandom;
    private boolean hasSeed;
    private MnemonicCode mnemonicCode = MnemonicCode.instance();
    private boolean isSegwit = false;

    private static final Logger log = LoggerFactory.getLogger(HDAccount.class);

    public HDAccount(MnemonicCode mnemonicCode, byte[] mnemonicSeed, CharSequence password) throws MnemonicException
            .MnemonicLengthException, EncryptionException, MnemonicException.MnemonicWordException, MnemonicException.MnemonicChecksumException {
        this(mnemonicCode, mnemonicSeed, password, true);
    }

    // import
    public HDAccount(MnemonicCode mnemonicCode, byte[] mnemonicSeed, CharSequence password,
                     boolean isSyncedComplete) throws MnemonicException.MnemonicLengthException, EncryptionException, MnemonicException.MnemonicWordException, MnemonicException.MnemonicChecksumException {
        super();
        this.mnemonicCode = mnemonicCode;
        this.mnemonicSeed = mnemonicSeed;
        hdSeed = seedFromMnemonic(mnemonicCode, mnemonicSeed);
        DeterministicKey master = HDKeyDerivation.createMasterPrivateKey(hdSeed);
        EncryptedData encryptedHDSeed = new EncryptedData(hdSeed, password, isFromXRandom);
        EncryptedData encryptedMnemonicSeed = new EncryptedData(mnemonicSeed, password,
                isFromXRandom);

        byte[] validMnemonicSeed = encryptedMnemonicSeed.decrypt(password);
        byte[] validHdSeed = seedFromMnemonic(mnemonicCode, validMnemonicSeed);
        if (!Arrays.equals(mnemonicSeed, validMnemonicSeed) || !Arrays.equals(hdSeed, validHdSeed)) {
            throw new EncryptionException();
        }

        DeterministicKey account = getAccount(master, AbstractHD.PurposePathLevel.Normal);
        DeterministicKey purpose49Account = getAccount(master, AbstractHD.PurposePathLevel.P2SHP2WPKH);
        account.clearPrivateKey();
        purpose49Account.clearPrivateKey();
        initHDAccount(account, purpose49Account, encryptedMnemonicSeed, encryptedHDSeed, isFromXRandom, password, isSyncedComplete, null, AddMode.Import);
    }

    // Create With Random
    public HDAccount(SecureRandom random, CharSequence password, HDAccountGenerationDelegate generationDelegate) throws MnemonicException.MnemonicLengthException, EncryptionException, MnemonicException.MnemonicWordException, MnemonicException.MnemonicChecksumException {
        isFromXRandom = random.getClass().getCanonicalName().indexOf("XRandom") >= 0;
        mnemonicSeed = new byte[16];
        random.nextBytes(mnemonicSeed);
        hdSeed = seedFromMnemonic(mnemonicCode, mnemonicSeed);
        EncryptedData encryptedHDSeed = new EncryptedData(hdSeed, password, isFromXRandom);
        EncryptedData encryptedMnemonicSeed = new EncryptedData(mnemonicSeed, password,
                isFromXRandom);

        byte[] validMnemonicSeed = encryptedMnemonicSeed.decrypt(password);
        byte[] validHdSeed = seedFromMnemonic(mnemonicCode, validMnemonicSeed);
        if (!Arrays.equals(mnemonicSeed, validMnemonicSeed) || !Arrays.equals(hdSeed, validHdSeed)) {
            throw new EncryptionException();
        }

        DeterministicKey master = HDKeyDerivation.createMasterPrivateKey(hdSeed);
        DeterministicKey account = getAccount(master, AbstractHD.PurposePathLevel.Normal);
        DeterministicKey purpose49Account = getAccount(master, AbstractHD.PurposePathLevel.P2SHP2WPKH);
        account.clearPrivateKey();
        purpose49Account.clearPrivateKey();

        initHDAccount(account, purpose49Account, encryptedMnemonicSeed, encryptedHDSeed, isFromXRandom, password, true, generationDelegate, AddMode.Create);
    }

    //use in import
    public HDAccount(MnemonicCode mnemonicCode, EncryptedData encryptedMnemonicSeed, CharSequence password, boolean
            isSyncedComplete)
            throws MnemonicException.MnemonicLengthException, EncryptionException, MnemonicException.MnemonicWordException, MnemonicException.MnemonicChecksumException {
        this.mnemonicCode = mnemonicCode;
        mnemonicSeed = encryptedMnemonicSeed.decrypt(password);
        hdSeed = seedFromMnemonic(mnemonicCode, mnemonicSeed);
        isFromXRandom = encryptedMnemonicSeed.isXRandom();
        EncryptedData encryptedHDSeed = new EncryptedData(hdSeed, password, isFromXRandom);
        DeterministicKey master = HDKeyDerivation.createMasterPrivateKey(hdSeed);
        DeterministicKey account = getAccount(master, AbstractHD.PurposePathLevel.Normal);
        DeterministicKey purpose49Account = getAccount(master, AbstractHD.PurposePathLevel.P2SHP2WPKH);
        account.clearPrivateKey();
        purpose49Account.clearPrivateKey();
        initHDAccount(account, purpose49Account, encryptedMnemonicSeed, encryptedHDSeed, isFromXRandom, password, isSyncedComplete,null, AddMode.Import);
    }

    public HDAccount(byte[] accountExtentedPub, byte[] p2shp2wpkhAccountExtentedPub) throws MnemonicException.MnemonicLengthException, EncryptionException, MnemonicException.MnemonicWordException, MnemonicException.MnemonicChecksumException {
        this(accountExtentedPub, p2shp2wpkhAccountExtentedPub, false);
    }

    public HDAccount(byte[] accountExtentedPub, byte[] p2shp2wpkhAccountExtentedPub, boolean isFromXRandom) throws MnemonicException.MnemonicLengthException, EncryptionException, MnemonicException.MnemonicWordException, MnemonicException.MnemonicChecksumException {
        this(accountExtentedPub, p2shp2wpkhAccountExtentedPub, isFromXRandom, true, null);
    }

    // monitor cold hd
    public HDAccount(byte[] accountExtentedPub, byte[] p2shp2wpkhAccountExtentedPub, boolean isFromXRandom, boolean isSyncedComplete,
                     HDAccount.HDAccountGenerationDelegate generationDelegate) throws MnemonicException.MnemonicLengthException, EncryptionException, MnemonicException.MnemonicWordException, MnemonicException.MnemonicChecksumException {
        super();
        this.isFromXRandom = isFromXRandom;
        DeterministicKey account = HDKeyDerivation.createMasterPubKeyFromExtendedBytes
                (accountExtentedPub);
        DeterministicKey accountPurpose49Key = p2shp2wpkhAccountExtentedPub == null ? null : HDKeyDerivation.createMasterPubKeyFromExtendedBytes
                (p2shp2wpkhAccountExtentedPub);
        initHDAccount(account, accountPurpose49Key, null, null, isFromXRandom, null, isSyncedComplete, generationDelegate, AddMode.Other);
    }

    private void initHDAccount(DeterministicKey accountKey,
                               DeterministicKey accountPurpose49Key,
                               EncryptedData encryptedMnemonicSeed,
                               EncryptedData encryptedHDSeed,
                               boolean isFromXRandom,
                               CharSequence password,
                               boolean isSyncedComplete,
                               HDAccount.HDAccountGenerationDelegate generationDelegate,
                               AddMode addMode) throws MnemonicException.MnemonicLengthException, EncryptionException, MnemonicException.MnemonicWordException, MnemonicException.MnemonicChecksumException {
        this.isFromXRandom = isFromXRandom;
        this.addMode = addMode;
        double progress = 0;
        if (generationDelegate != null) {
            generationDelegate.onHDAccountGenerationProgress(progress);
        }
        String address = null;
        if (encryptedMnemonicSeed != null && mnemonicSeed != null) {
            ECKey k = new ECKey(mnemonicSeed, null);
            address = k.toAddress();
            k.clearPrivateKey();
        }

        DeterministicKey internalKey = getChainRootKey(accountKey, AbstractHD.PathType
                .INTERNAL_ROOT_PATH);
        DeterministicKey externalKey = getChainRootKey(accountKey, AbstractHD.PathType
                .EXTERNAL_ROOT_PATH);
        DeterministicKey internalBIP49Key = null;
        DeterministicKey externalBIP49Key = null;
        if (accountPurpose49Key != null) {
            internalBIP49Key = getChainRootKey(accountPurpose49Key,
                    AbstractHD.PathType.INTERNAL_ROOT_PATH);
            externalBIP49Key = getChainRootKey(accountPurpose49Key,
                    AbstractHD.PathType.EXTERNAL_ROOT_PATH);
        }

        if (checkDuplicated(externalKey.getPubKeyExtended(), internalKey.getPubKeyExtended())) {
            throw new DuplicatedHDAccountException();
        }
        DeterministicKey key = externalKey.deriveSoftened(0);
        String firstAddress = key.toAddress();
        accountKey.wipe();

        progress += GenerationPreStartProgress;
        if (generationDelegate != null) {
            generationDelegate.onHDAccountGenerationProgress(progress);
        }

        double itemProgress = (1.0 - GenerationPreStartProgress) / (LOOK_AHEAD_SIZE * 2);

        List<HDAccount.HDAccountAddress> externalAddresses = new ArrayList<HDAccount
                .HDAccountAddress>();
        List<HDAccount.HDAccountAddress> internalAddresses = new ArrayList<HDAccount
                .HDAccountAddress>();
        List<HDAccount.HDAccountAddress> externalBIP49Addresses = new ArrayList<HDAccountAddress>();
        List<HDAccount.HDAccountAddress> internalBIP49Addresses = new ArrayList<HDAccountAddress>();
        for (int i = 0;
             i < LOOK_AHEAD_SIZE;
             i++) {
            byte[] subExternalPub = externalKey.deriveSoftened(i).getPubKey();
            HDAccount.HDAccountAddress externalAddress = new HDAccount.HDAccountAddress
                    (subExternalPub, AbstractHD.PathType.EXTERNAL_ROOT_PATH, i, isSyncedComplete,
                            hdSeedId);
            externalAddresses.add(externalAddress);
            progress += itemProgress;
            if (generationDelegate != null) {
                generationDelegate.onHDAccountGenerationProgress(progress);
            }

            byte[] subInternalPub = internalKey.deriveSoftened(i).getPubKey();
            HDAccount.HDAccountAddress internalAddress = new HDAccount.HDAccountAddress
                    (subInternalPub, AbstractHD.PathType.INTERNAL_ROOT_PATH, i, isSyncedComplete,
                            hdSeedId);
            internalAddresses.add(internalAddress);
            progress += itemProgress;
            if (generationDelegate != null) {
                generationDelegate.onHDAccountGenerationProgress(progress);
            }

            if (externalBIP49Key != null) {
                byte[] subExternalBIP49Pub = externalBIP49Key.deriveSoftened(i).getPubKey();
                HDAccount.HDAccountAddress externalBIP49Address = new HDAccount.HDAccountAddress
                        (subExternalBIP49Pub, AbstractHD.PathType.EXTERNAL_BIP49_PATH, i, isSyncedComplete,
                                hdSeedId);
                externalBIP49Addresses.add(externalBIP49Address);
                progress += itemProgress;
                if (generationDelegate != null) {
                    generationDelegate.onHDAccountGenerationProgress(progress);
                }
            }

            if (internalBIP49Key != null) {
                byte[] subInternalBIP49Pub = internalBIP49Key.deriveSoftened(i).getPubKey();
                HDAccount.HDAccountAddress internalBIP49Address = new HDAccount.HDAccountAddress
                        (subInternalBIP49Pub, AbstractHD.PathType.INTERNAL_BIP49_PATH, i, isSyncedComplete,
                                hdSeedId);
                internalBIP49Addresses.add(internalBIP49Address);
                progress += itemProgress;
                if (generationDelegate != null) {
                    generationDelegate.onHDAccountGenerationProgress(progress);
                }
            }
        }
        if (encryptedMnemonicSeed == null) {
            hdSeedId = AbstractDb.hdAccountProvider.addMonitoredHDAccount(firstAddress,
                    isFromXRandom, externalKey.getPubKeyExtended(), internalKey.getPubKeyExtended
                            ());
            hasSeed = false;
        } else {
            hdSeedId = AbstractDb.hdAccountProvider.addHDAccount(encryptedMnemonicSeed
                    .toEncryptedString(), encryptedHDSeed.toEncryptedString(), firstAddress,
                    isFromXRandom, address, externalKey.getPubKeyExtended(), internalKey
                            .getPubKeyExtended(), addMode);
            hasSeed = true;
            try {
                getSeedWords(password);
            } catch (Exception ex) {
                validFailedDelete(password);
                internalKey.wipe();
                externalKey.wipe();
                if (internalBIP49Key != null) {
                    internalBIP49Key.wipe();
                }
                if (externalBIP49Key != null) {
                    externalBIP49Key.wipe();
                }
                throw new EncryptionException();
            }
        }

        if (externalBIP49Key != null && externalBIP49Key != null) {
            AbstractDb.hdAccountProvider.addHDAccountSegwitPub(hdSeedId, externalBIP49Key.getPubKeyExtended(), internalBIP49Key.getPubKeyExtended());
        }
        for (HDAccount.HDAccountAddress addr : externalAddresses) {
            addr.setHdAccountId(hdSeedId);
        }
        for (HDAccount.HDAccountAddress addr : internalAddresses) {
            addr.setHdAccountId(hdSeedId);
        }
        AbstractDb.hdAccountAddressProvider.addAddress(externalAddresses);
        AbstractDb.hdAccountAddressProvider.addAddress(internalAddresses);
        if (externalBIP49Addresses.size() > 0) {
            for (HDAccount.HDAccountAddress addr : externalBIP49Addresses) {
                addr.setHdAccountId(hdSeedId);
            }
            AbstractDb.hdAccountAddressProvider.addAddress(externalBIP49Addresses);
        }
        if (internalBIP49Addresses.size() > 0) {
            for (HDAccount.HDAccountAddress addr : internalBIP49Addresses) {
                addr.setHdAccountId(hdSeedId);
            }
            AbstractDb.hdAccountAddressProvider.addAddress(internalBIP49Addresses);
        }
        internalKey.wipe();
        externalKey.wipe();
        if (internalBIP49Key != null) {
            internalBIP49Key.wipe();
        }
        if (externalBIP49Key != null) {
            externalBIP49Key.wipe();
        }
    }

    public HDAccount(int seedId) {
        this.hdSeedId = seedId;
        this.isFromXRandom = AbstractDb.hdAccountProvider.hdAccountIsXRandom(seedId);
        hasSeed = AbstractDb.hdAccountProvider.hasMnemonicSeed(this.hdSeedId);
        this.addMode = AbstractDb.addressProvider.getAddressAddMode(String.valueOf(hdSeedId));
        updateBalance();
    }

    public void validFailedDelete(CharSequence password) {
        if (AddressManager.getInstance().noAddress()) {
            AbstractDb.addressProvider.deletePassword(password);
        }
        AbstractDb.hdAccountProvider.deleteHDAccount(hdSeedId);
        AbstractDb.hdAccountAddressProvider.deleteHDAccountAddress(hdSeedId);
    }

    private String getValidFirstAddress(List<String> words) throws MnemonicException.MnemonicLengthException,
            MnemonicException.MnemonicWordException, MnemonicException.MnemonicChecksumException {
        if (words == null || words.size() == 0) {
            throw new MnemonicException.MnemonicLengthException("Word list size must be multiple " +
                    "" + "of three words.");
        }
        byte[] mnemonicSeed = mnemonicCode.toEntropy(words);
        byte[] hdSeed = seedFromMnemonic(mnemonicCode, mnemonicSeed);
        DeterministicKey master = HDKeyDerivation.createMasterPrivateKey(hdSeed);
        DeterministicKey account = getAccount(master, AbstractHD.PurposePathLevel.Normal);
        DeterministicKey externalKey = getChainRootKey(account, AbstractHD.PathType.EXTERNAL_ROOT_PATH);
        DeterministicKey key = externalKey.deriveSoftened(0);
        String firstAddress = key.toAddress();
        master.wipe();
        account.wipe();
        externalKey.wipe();
        key.wipe();
        return firstAddress;
    }

    public String getFullEncryptPrivKey() {
        if (!hasPrivKey()) {
            return null;
        }
        String encryptPrivKey = getEncryptedMnemonicSeed();
        return PrivateKeyUtil.getFullencryptHDMKeyChain(isFromXRandom, encryptPrivKey);
    }

    public String getQRCodeFullEncryptPrivKey() {
        if (!hasPrivKey()) {
            return null;
        }
        return mnemonicCode.getMnemonicWordList().getHdQrCodeFlag() + getFullEncryptPrivKey();
    }

    public byte[] getInternalPub(AbstractHD.PathType pathType) {
        IHDAccountProvider provider = AbstractDb.hdAccountProvider;
        if (pathType == AbstractHD.PathType.INTERNAL_BIP49_PATH) {
            return provider.getSegwitInternalPub(hdSeedId);
        } else {
            return provider.getInternalPub(hdSeedId);
        }
    }

    public byte[] getExternalPub(AbstractHD.PathType pathType) {
        IHDAccountProvider provider = AbstractDb.hdAccountProvider;
        if (pathType == AbstractHD.PathType.EXTERNAL_BIP49_PATH) {
            return provider.getSegwitExternalPub(hdSeedId);
        } else {
            return provider.getExternalPub(hdSeedId);
        }
    }

    public String getFirstAddressFromDb() {
        return AbstractDb.hdAccountProvider.getHDFirstAddress(hdSeedId);
    }

    public synchronized void supplyEnoughKeys(boolean isSyncedComplete) {
        AbstractHD.PathType externalPath = AbstractHD.PathType.EXTERNAL_ROOT_PATH;
        int lackOfExternal = issuedExternalIndex(externalPath) + 1 + LOOK_AHEAD_SIZE -
                allGeneratedExternalAddressCount(externalPath);
        if (lackOfExternal > 0) {
            supplyNewExternalKey(lackOfExternal, isSyncedComplete, externalPath);
        }

        AbstractHD.PathType internalPath = AbstractHD.PathType.INTERNAL_ROOT_PATH;
        int lackOfInternal = issuedInternalIndex(internalPath) + 1 + LOOK_AHEAD_SIZE -
                allGeneratedInternalAddressCount(internalPath);
        if (lackOfInternal > 0) {
            supplyNewInternalKey(lackOfInternal, isSyncedComplete, internalPath);
        }

        boolean repaired = fillSegwitAddresses(AbstractHD.PathType.EXTERNAL_BIP49_PATH, isSyncedComplete, null);
        fillSegwitAddresses(AbstractHD.PathType.INTERNAL_BIP49_PATH, isSyncedComplete, null);
        if (repaired) PeerManager.instance().refreshBloomFilterAndMempool();
    }

    private int nextAddressIndex(AbstractHD.PathType path) {
        int issued = AbstractDb.hdAccountAddressProvider.issuedIndex(hdSeedId, path);
        return issued < -1 || issued > Integer.MAX_VALUE - LOOK_AHEAD_SIZE ? -1 : issued + 1;
    }

    private byte[] branchPub(AbstractHD.PathType path) {
        return path.isExternal() ? getExternalPub(path) : getInternalPub(path);
    }

    public boolean hasCompleteSegwitAddresses() {
        return hasSegwitAddresses(AbstractHD.PathType.EXTERNAL_BIP49_PATH)
                && hasSegwitAddresses(AbstractHD.PathType.INTERNAL_BIP49_PATH);
    }

    private boolean emptyBranch(AbstractHD.PathType path) {
        return AbstractDb.hdAccountAddressProvider.allGeneratedAddressCount(hdSeedId, path) == 0
                && nextAddressIndex(path) == 0;
    }

    public boolean needsMonitoredSegwitRepair() {
        if (hasPrivKey()) return false;
        try {
            byte[] external = branchPub(AbstractHD.PathType.EXTERNAL_BIP49_PATH);
            byte[] internal = branchPub(AbstractHD.PathType.INTERNAL_BIP49_PATH);
            return external != null && external.length == 65 && internal != null && internal.length == 65
                    && (emptyBranch(AbstractHD.PathType.EXTERNAL_BIP49_PATH)
                    || emptyBranch(AbstractHD.PathType.INTERNAL_BIP49_PATH));
        } catch (RuntimeException e) {
            // Never interpret a failed database read as an empty branch.
            log.warn("Could not check monitored HD addresses", e);
            return false;
        }
    }

    // An empty branch has no address to cross-check. Verify the original cold wallet's
    // monitor QR against all four stored branch keys before restoring missing batches.
    public synchronized boolean repairMonitoredSegwitAddresses(DeterministicKey regular, DeterministicKey segwit) {
        if (regular == null || segwit == null || !regular.isPubKeyOnly() || !segwit.isPubKeyOnly()
                || !needsMonitoredSegwitRepair() || Arrays.equals(regular.getPubKeyExtended(), segwit.getPubKeyExtended())) {
            return false;
        }
        List<HDAccountAddress> batch = new ArrayList<>();
        for (AbstractHD.PathType path : AbstractHD.PathType.values()) {
            DeterministicKey root = getChainRootKey(path.isSegwit() ? segwit : regular,
                    path.isExternal() ? AbstractHD.PathType.EXTERNAL_ROOT_PATH : AbstractHD.PathType.INTERNAL_ROOT_PATH);
            if (!Arrays.equals(root.getPubKeyExtended(), branchPub(path))) return false;
            if (path == AbstractHD.PathType.EXTERNAL_ROOT_PATH
                    && !root.deriveSoftened(0).toAddress().equals(getFirstAddressFromDb())) return false;
            if (!emptyBranch(path)) {
                if (verifiedAddress(path, 0) == null) return false;
                continue;
            }
            // Import may have stopped before even the regular batches were written.
            // Leave every recovered address unsynced so history is checked on restart.
            for (int i = 0; i < LOOK_AHEAD_SIZE; i++) {
                batch.add(new HDAccountAddress(root.deriveSoftened(i).getPubKey(), path, i, false, hdSeedId));
            }
        }
        return !batch.isEmpty() && insertMissingAddresses(AbstractDb.hdAccountAddressProvider, batch);
    }

    private boolean hasSegwitAddresses(AbstractHD.PathType path) {
        int next = nextAddressIndex(path);
        return verifiedAddress(path, next) != null && AbstractDb.hdAccountAddressProvider
                .missingAddressIndexes(hdSeedId, path, next, LOOK_AHEAD_SIZE).isEmpty();
    }

    // Count alone cannot detect a gap left by a partially written address batch.
    // Return true for repairs inside the window, excluding the routine one-key append.
    private boolean fillSegwitAddresses(AbstractHD.PathType path, boolean synced, byte[] seedPub) {
        byte[] pub = seedPub == null ? branchPub(path) : seedPub.clone();
        if (pub == null || pub.length != 65) return false;
        int next = nextAddressIndex(path);
        if (next < 0) return false;
        IHDAccountAddressProvider provider = AbstractDb.hdAccountAddressProvider;
        Set<Integer> missing = provider.missingAddressIndexes(hdSeedId, path, next, LOOK_AHEAD_SIZE);
        if (missing.isEmpty()) return false;
        List<HDAccountAddress> batch = new ArrayList<>(missing.size());
        try {
            DeterministicKey root = HDKeyDerivation.createMasterPubKeyFromExtendedBytes(pub);
            if (seedPub == null) {
                // Cross-check the issued branch and both sides of every gap. A tail append
                // only needs the endpoints of the existing range.
                Set<Integer> checks = new HashSet<>();
                if (next > 0) {
                    checks.add(0);
                    checks.add(next - 1);
                }
                int remaining = LOOK_AHEAD_SIZE - missing.size();
                if (Collections.min(missing) < next + remaining) {
                    for (int offset = 0; offset < LOOK_AHEAD_SIZE; offset++) checks.add(next + offset);
                    checks.removeAll(missing);
                } else if (remaining > 0) {
                    checks.add(next);
                    checks.add(next + remaining - 1);
                }
                if (checks.isEmpty()) return false;
                for (int index : checks) {
                    HDAccountAddress existing = provider.addressForPath(hdSeedId, path, index);
                    if (existing == null || !root.deriveSoftened(index).toSegwitAddress().equals(existing.getAddress())) {
                        return false;
                    }
                }
            }
            for (int index : missing) {
                batch.add(new HDAccountAddress(root.deriveSoftened(index).getPubKey(), path, index, synced, hdSeedId));
            }
        } catch (IllegalArgumentException | HDDerivationException e) {
            log.warn("Invalid SegWit public key for {}", path);
            return false;
        }
        if (!insertMissingAddresses(provider, batch)) return false;
        return missing.size() > 1 || !missing.contains(next + (LOOK_AHEAD_SIZE - 1));
    }

    private boolean insertMissingAddresses(IHDAccountAddressProvider provider, List<HDAccountAddress> batch) {
        // An address can already exist at a different index, even outside this window.
        List<String> candidates = new ArrayList<>(batch.size());
        for (HDAccountAddress address : batch) candidates.add(address.getAddress());
        synchronized (provider) {
            if (!provider.getBelongAccountAddresses(candidates).isEmpty()) return false;
            provider.addAddress(batch);
        }
        return true;
    }

    public synchronized void addSegwitPub(CharSequence password) {
        IHDAccountProvider provider = AbstractDb.hdAccountProvider;
        if (provider.getHDAccountEncryptSeed(hdSeedId) == null || hasCompleteSegwitAddresses()) return;
        DeterministicKey master = null, account = null, external = null, internal = null;
        try {
            master = masterKey(password);
            if (master == null) return;
            account = getAccount(master, AbstractHD.PurposePathLevel.P2SHP2WPKH);
            external = getChainRootKey(account, AbstractHD.PathType.EXTERNAL_ROOT_PATH);
            internal = getChainRootKey(account, AbstractHD.PathType.INTERNAL_ROOT_PATH);
            byte[] externalPub = external.getPubKeyExtended();
            byte[] internalPub = internal.getPubKeyExtended();
            if (provider.getSegwitExternalPub(hdSeedId) == null && provider.getSegwitInternalPub(hdSeedId) == null) {
                provider.addHDAccountSegwitPub(hdSeedId, externalPub, internalPub);
            }
            // Only repair a previous attempt if both persisted branches belong to this account.
            if (!Arrays.equals(provider.getSegwitExternalPub(hdSeedId), externalPub) ||
                    !Arrays.equals(provider.getSegwitInternalPub(hdSeedId), internalPub)) return;
            boolean synced = isSyncComplete();
            fillSegwitAddresses(AbstractHD.PathType.EXTERNAL_BIP49_PATH, synced, externalPub);
            fillSegwitAddresses(AbstractHD.PathType.INTERNAL_BIP49_PATH, synced, internalPub);
        } catch (MnemonicException e) {
            log.warn("Unable to derive SegWit addresses", e);
        } finally {
            if (external != null) external.wipe();
            if (internal != null) internal.wipe();
            if (account != null) account.wipe();
            if (master != null) master.wipe();
        }
    }

    private void supplyNewInternalKey(int count, boolean isSyncedComplete, AbstractHD.PathType pathType) {
        byte[] internalPub = getInternalPub(pathType);
        if (internalPub == null) {
            return;
        }
        DeterministicKey root = HDKeyDerivation.createMasterPubKeyFromExtendedBytes(internalPub);
        int firstIndex = allGeneratedInternalAddressCount(pathType);
        ArrayList<HDAccountAddress> as = new ArrayList<HDAccountAddress>();
        for (int i = firstIndex;
             i < firstIndex + count;
             i++) {
            as.add(new HDAccountAddress(root.deriveSoftened(i).getPubKey(), pathType, i,
                    isSyncedComplete, hdSeedId));
        }
        AbstractDb.hdAccountAddressProvider.addAddress(as);
        log.info("HD supplied {} internal addresses", as.size());
    }

    private void supplyNewExternalKey(int count, boolean isSyncedComplete, AbstractHD.PathType pathType) {
        byte[] externalPub = getExternalPub(pathType);
        if (externalPub == null) {
            return;
        }
        DeterministicKey root = HDKeyDerivation.createMasterPubKeyFromExtendedBytes(externalPub);
        int firstIndex = allGeneratedExternalAddressCount(pathType);
        ArrayList<HDAccountAddress> as = new ArrayList<HDAccountAddress>();
        for (int i = firstIndex;
             i < firstIndex + count;
             i++) {
            as.add(new HDAccountAddress(root.deriveSoftened(i).getPubKey(), pathType, i, isSyncedComplete, hdSeedId));
        }
        AbstractDb.hdAccountAddressProvider.addAddress(as);
        log.info("HD supplied {} external addresses", as.size());
    }

    protected String getEncryptedMnemonicSeed() {
        if (!hasPrivKey()) {
            return null;
        }
        return AbstractDb.hdAccountProvider.getHDAccountEncryptMnemonicSeed(hdSeedId);
    }

    protected String getEncryptedHDSeed() {
        if (!hasPrivKey()) {
            return null;
        }
        return AbstractDb.hdAccountProvider.getHDAccountEncryptSeed(hdSeedId);
    }

    public String getAddress(boolean... isSegwits) {
        boolean isSegwit = isSegwits == null || isSegwits.length == 0 ? false : isSegwits[0];
        AbstractHD.PathType pathType = isSegwit ? AbstractHD.PathType.EXTERNAL_BIP49_PATH : AbstractHD.PathType.EXTERNAL_ROOT_PATH;
        String address = AbstractDb.hdAccountAddressProvider.externalAddress(this.hdSeedId, pathType);
        if (address == null && isSegwit) {
            address = AbstractDb.hdAccountAddressProvider.externalAddress(this.hdSeedId, AbstractHD.PathType.EXTERNAL_ROOT_PATH);
        }
        return address;
    }

    public String getShortAddress(boolean isSegwit) {
        return Utils.shortenAddress(getAddress(isSegwit));
    }

    public int issuedInternalIndex(AbstractHD.PathType pathType) {
        return AbstractDb.hdAccountAddressProvider.issuedIndex(this.hdSeedId, pathType);
    }

    public int issuedExternalIndex(AbstractHD.PathType pathType) {
        return AbstractDb.hdAccountAddressProvider.issuedIndex(this.hdSeedId, pathType);
    }

    private int allGeneratedInternalAddressCount(AbstractHD.PathType pathType) {
        return AbstractDb.hdAccountAddressProvider.allGeneratedAddressCount(this.hdSeedId,
                pathType);
    }

    private int allGeneratedExternalAddressCount(AbstractHD.PathType pathType) {
        return AbstractDb.hdAccountAddressProvider.allGeneratedAddressCount(this.hdSeedId,
                pathType);
    }

    public HDAccountAddress addressForPath(AbstractHD.PathType type, int index) {

        assert index < ((type == AbstractHD.PathType.EXTERNAL_ROOT_PATH ||
                type == AbstractHD.PathType.EXTERNAL_BIP49_PATH ) ?
                allGeneratedExternalAddressCount(type)
                : allGeneratedInternalAddressCount(type));
        return AbstractDb.hdAccountAddressProvider.addressForPath(this.hdSeedId, type, index);
    }

    public boolean requestNewReceivingAddress(AbstractHD.PathType... pathTypes) {
        boolean result = AbstractDb.hdAccountAddressProvider.requestNewReceivingAddress(this.hdSeedId, pathTypes);
        if (result) {
            supplyEnoughKeys(true);
        }
        return result;
    }

    public void onNewTx(Tx tx, Tx.TxNotificationType txNotificationType) {
        supplyEnoughKeys(true);
        long deltaBalance = getDeltaBalance();
        AbstractApp.notificationService.notificatTx(hasPrivKey() ? HDAccountPlaceHolder :
                        HDAccountMonitoredPlaceHolder, tx, txNotificationType,
                deltaBalance);
    }

    public boolean isTxRelated(Tx tx, List<String> inAddresses) {
        return getRelatedAddressesForTx(tx, inAddresses).size() > 0;
    }

    public boolean initTxs(List<Tx> txs) {
        AbstractDb.txProvider.addTxs(txs);
        notificatTx(null, Tx.TxNotificationType.txFromApi);
        return true;
    }

    public void notificatTx(Tx tx, Tx.TxNotificationType txNotificationType) {
        long deltaBalance = getDeltaBalance();
        AbstractApp.notificationService.notificatTx(hasPrivKey() ? HDAccountPlaceHolder :
                HDAccountMonitoredPlaceHolder, tx, txNotificationType, deltaBalance);
    }

    private long getDeltaBalance() {
        long oldBalance = this.balance;
        this.updateBalance();
        return this.balance - oldBalance;
    }

    public List<Tx> getTxs(int page) {
        return handleTxs(AbstractDb.hdAccountAddressProvider.getTxAndDetailByHDAccount(this.hdSeedId, page));
    }

    @Override
    public List<Tx> getTxs() {
        return handleTxs(AbstractDb.hdAccountAddressProvider.getTxAndDetailByHDAccount(this.hdSeedId));
    }

    private List<Tx> handleTxs(List<Tx> txs) {
        List<Tx> tTxs = new ArrayList<Tx>();
        for (Tx tx: txs) {
            boolean isAdd = false;
            for (Out out: tx.getOuts()) {
                if (out.getOutAddress() == null) {
                    continue;
                }
                List<String> addresses = new ArrayList<String>();
                addresses.add(out.getOutAddress());
                if (out.getOutStatus() != Out.OutStatus.reloadSpent && isSendFromMe(addresses)) {
                    isAdd = true;
                    break;
                } else if (!out.getOutStatus().isReload()) {
                    isAdd = true;
                    break;
                }
            }
            if (isAdd) {
                tTxs.add(tx);
            }
        }
        return tTxs;
    }

    public int txCount() {
        return AbstractDb.hdAccountAddressProvider.hdAccountTxCount(this.hdSeedId);
    }

    public void updateBalance() {
        this.balance = AbstractDb.hdAccountAddressProvider.getHDAccountConfirmedBalance(hdSeedId)
                + calculateUnconfirmedBalance();
    }

    private long calculateUnconfirmedBalance() {
        long balance = 0;

        List<Tx> txs = AbstractDb.hdAccountAddressProvider.getHDAccountUnconfirmedTx(this.hdSeedId);
        Collections.sort(txs);

        Set<byte[]> invalidTx = new HashSet<byte[]>();
        Set<OutPoint> spentOut = new HashSet<OutPoint>();
        Set<OutPoint> unspendOut = new HashSet<OutPoint>();

        for (int i = txs.size() - 1;
             i >= 0;
             i--) {
            Set<OutPoint> spent = new HashSet<OutPoint>();
            Tx tx = txs.get(i);

            Set<byte[]> inHashes = new HashSet<byte[]>();
            for (In in : tx.getIns()) {
                spent.add(new OutPoint(in.getPrevTxHash(), in.getPrevOutSn()));
                inHashes.add(in.getPrevTxHash());
            }

            if (tx.getBlockNo() == Tx.TX_UNCONFIRMED
                    && (Utils.isIntersects(spent, spentOut) || Utils.isIntersects(inHashes,
                    invalidTx))) {
                invalidTx.add(tx.getTxHash());
                continue;
            }

            spentOut.addAll(spent);
            HashSet<String> addressSet = getBelongAccountAddresses(tx.getOutAddressList());
            for (Out out : tx.getOuts()) {
                if (addressSet.contains(out.getOutAddress())) {
                    unspendOut.add(new OutPoint(tx.getTxHash(), out.getOutSn()));
                    balance += out.getOutValue();
                }
            }
            spent.clear();
            spent.addAll(unspendOut);
            spent.retainAll(spentOut);
            for (OutPoint o : spent) {
                Tx tx1 = AbstractDb.txProvider.getTxDetailByTxHash(o.getTxHash());
                unspendOut.remove(o);
                for (Out out : tx1.getOuts()) {
                    if (out.getOutSn() == o.getOutSn()) {
                        balance -= out.getOutValue();
                    }
                }
            }
        }
        return balance;
    }

    public List<HDAccountAddress> getRelatedAddressesForTx(Tx tx, List<String> inAddresses) {
        List<String> outAddressList = new ArrayList<String>();
        List<HDAccountAddress> hdAccountAddressList = new ArrayList<HDAccountAddress>();
        for (Out out : tx.getOuts()) {
            String outAddress = out.getOutAddress();
            outAddressList.add(outAddress);
        }
        List<HDAccountAddress> belongAccountOfOutList = AbstractDb.hdAccountAddressProvider
                .belongAccount(this.hdSeedId, outAddressList);
        if (belongAccountOfOutList != null
                && belongAccountOfOutList.size() > 0) {
            hdAccountAddressList.addAll(belongAccountOfOutList);
        }

        List<HDAccountAddress> belongAccountOfInList = getAddressFromIn(inAddresses);
        if (belongAccountOfInList != null && belongAccountOfInList.size() > 0) {
            hdAccountAddressList.addAll(belongAccountOfInList);
        }

        return hdAccountAddressList;
    }

    public HashSet<String> getBelongAccountAddresses(List<String> addressList) {
        return AbstractDb.hdAccountAddressProvider.getBelongAccountAddresses(this.hdSeedId, addressList);
    }

    public Tx newTx(String toAddress, Long amount, boolean isSegwitChangeAddress, CharSequence password, Long dynamicFeeBase) throws
            TxBuilderException, MnemonicException.MnemonicLengthException {
        return newTx(new String[]{toAddress}, new Long[]{amount}, isSegwitChangeAddress, password, dynamicFeeBase);
    }

    public Tx newTx(String[] toAddresses, Long[] amounts, boolean isSegwitChangeAddress, CharSequence password, Long dynamicFeeBase) throws
            TxBuilderException, MnemonicException.MnemonicLengthException {
        if (password != null && !hasPrivKey()) {
            throw new RuntimeException("Can not sign without private key");
        }
        Tx tx = newTx(toAddresses, amounts, isSegwitChangeAddress, dynamicFeeBase, !hasPrivKey());

        List<HDAccountAddress> signingAddresses = getSigningAddressesForInputs(tx.getIns());
        assert signingAddresses.size() == tx.getIns().size();

        DeterministicKey master = masterKey(password);
        if (master == null) {
            return null;
        }
        DeterministicKey accountKey = getAccount(master, AbstractHD.PurposePathLevel.Normal);
        DeterministicKey segwitAccountKey = getAccount(master, AbstractHD.PurposePathLevel.P2SHP2WPKH);
        DeterministicKey external = getChainRootKey(accountKey, AbstractHD.PathType
                .EXTERNAL_ROOT_PATH);
        DeterministicKey internal = getChainRootKey(accountKey, AbstractHD.PathType
                .INTERNAL_ROOT_PATH);
        DeterministicKey segwitExternal = getChainRootKey(segwitAccountKey, AbstractHD.PathType
                .EXTERNAL_ROOT_PATH);
        DeterministicKey segwitInternal = getChainRootKey(segwitAccountKey, AbstractHD.PathType
                .INTERNAL_ROOT_PATH);
        accountKey.wipe();
        segwitAccountKey.wipe();
        master.wipe();
        ArrayList<byte[]> signatures = new ArrayList<byte[]>();
        HashMap<String, DeterministicKey> addressToKeyMap = new HashMap<String, DeterministicKey>
                (signingAddresses.size());
        List<byte[]> witnesses = new ArrayList<byte[]>();

        for (int i = 0; i < signingAddresses.size(); i++) {
            HDAccountAddress a = signingAddresses.get(i);

            if (!addressToKeyMap.containsKey(a.getAddress())) {
                if (a.getPathType() == AbstractHD.PathType.EXTERNAL_ROOT_PATH) {
                    addressToKeyMap.put(a.getAddress(), external.deriveSoftened(a.index));
                } else if (a.getPathType() == AbstractHD.PathType.INTERNAL_ROOT_PATH) {
                    addressToKeyMap.put(a.getAddress(), internal.deriveSoftened(a.index));
                } else if (a.getPathType() == AbstractHD.PathType.EXTERNAL_BIP49_PATH) {
                    addressToKeyMap.put(a.getAddress(), segwitExternal.deriveSoftened(a.index));
                    if (!tx.isSegwitAddress()) {
                        tx.setIsSegwitAddress(true);
                    }
                } else {
                    addressToKeyMap.put(a.getAddress(), segwitInternal.deriveSoftened(a.index));
                    if (!tx.isSegwitAddress()) {
                        tx.setIsSegwitAddress(true);
                    }
                }
            }

            DeterministicKey key = addressToKeyMap.get(a.getAddress());
            assert key != null;
            In in = tx.getIns().get(i);
            if (a.getPathType().isSegwit()) {
                signatures.add(getRedeemScript(key.getPubKey()));
                byte[] unsignedHash = tx.getSegwitUnsignedInHashes(key.getRedeemScript(), in);
                witnesses.add(getWitness(key.getPubKey(), getSign(key, unsignedHash)));
            } else {
                byte[] unsignedHash = tx.getUnsignedInHashes(in);
                TransactionSignature signature = new TransactionSignature(key.sign(unsignedHash, null), TransactionSignature.SigHash.ALL, false);
                signatures.add(ScriptBuilder.createInputScript(signature, key).getProgram());
                byte[] witness = {0x00};
                witnesses.add(witness);
            }
        }
        tx.setWitnesses(witnesses);
        tx.signWithSignatures(signatures);
        assert tx.verifySignatures();
        tx.setIsSigned(true);

        external.wipe();
        internal.wipe();
        for (DeterministicKey key : addressToKeyMap.values()) {
            key.wipe();
        }

        return tx;
    }

    public List<Tx> newForkTx(String toAddresses, Long amounts, CharSequence password, SplitCoin splitCoin, String...blockHash) throws
            TxBuilderException, MnemonicException.MnemonicLengthException {
        if (password != null && !hasPrivKey()) {
            throw new RuntimeException("Can not sign without private key");
        }
        List<Tx> txs = newForkTx(toAddresses, amounts, splitCoin, !hasPrivKey());
        for (Tx tx: txs) {
            if(blockHash != null && blockHash.length > 0) {
                tx.setBlockHash(Utils.hexStringToByteArray(blockHash[0]));
            }
            List<HDAccountAddress> signingAddresses = getSigningAddressesForInputs(tx.getIns());
            assert signingAddresses.size() == tx.getIns().size();
            DeterministicKey master = masterKey(password);
            if (master == null) {
                return null;
            }
            DeterministicKey accountKey = getAccount(master);
            DeterministicKey external = getChainRootKey(accountKey, AbstractHD.PathType
                    .EXTERNAL_ROOT_PATH);
            DeterministicKey internal = getChainRootKey(accountKey, AbstractHD.PathType
                    .INTERNAL_ROOT_PATH);
            accountKey.wipe();
            master.wipe();
            List<byte[]> unsignedHashes = tx.getSplitCoinForkUnsignedInHashes(splitCoin);
            assert unsignedHashes.size() == signingAddresses.size();
            ArrayList<byte[]> signatures = new ArrayList<byte[]>();
            HashMap<String, DeterministicKey> addressToKeyMap = new HashMap<String, DeterministicKey>
                    (signingAddresses.size());
            for (int i = 0;
                 i < signingAddresses.size();
                 i++) {
                HDAccountAddress a = signingAddresses.get(i);
                byte[] unsigned = unsignedHashes.get(i);

                if (!addressToKeyMap.containsKey(a.getAddress())) {
                    if (a.getPathType() == AbstractHD.PathType.EXTERNAL_ROOT_PATH) {
                        addressToKeyMap.put(a.getAddress(), external.deriveSoftened(a.index));
                    } else {
                        addressToKeyMap.put(a.getAddress(), internal.deriveSoftened(a.index));
                    }
                }
                DeterministicKey key = addressToKeyMap.get(a.getAddress());
                assert key != null;
                TransactionSignature signature = new TransactionSignature(key.sign(unsigned, null),
                        splitCoin.getSigHash(), false);
                signatures.add(ScriptBuilder.createInputScript(signature, key).getProgram());
            }

            tx.signWithSignatures(signatures);
            assert tx.verifySignatures();
            external.wipe();
            internal.wipe();
            for (DeterministicKey key : addressToKeyMap.values()) {
                key.wipe();
            }
        }
        return txs;
    }

    public List<Tx> extractBcc(String toAddresses, Long amounts, List<Out> outs, AbstractHD.PathType path, int index, CharSequence password) throws
            TxBuilderException, MnemonicException.MnemonicLengthException {
        if (password != null && !hasPrivKey()) {
            throw new RuntimeException("Can not sign without private key");
        }
        List<Tx> txs = newForkTx(toAddresses, amounts, outs, SplitCoin.BCC, !hasPrivKey());
        for (Tx tx: txs) {
            DeterministicKey master = masterKey(password);
            if (master == null) {
                return null;
            }
            long [] preOutValue = new long[outs.size()];
            for (int idx = 0; idx < outs.size();idx++) {
                preOutValue[idx] = outs.get(idx).getOutValue();
            }
            List<byte[]> unsignedHashes = tx.getUnsignedHashesForBcc(preOutValue);
            assert unsignedHashes.size() == tx.getIns().size();
            ArrayList<byte[]> signatures = new ArrayList<byte[]>();

            for (int i = 0;
                 i < tx.getIns().size();
                 i++) {
                byte[] unsigned = unsignedHashes.get(i);
                DeterministicKey xPrivate  = getAccount(master);
                DeterministicKey pathPrivate = xPrivate.deriveSoftened(path.getValue());
                DeterministicKey key = pathPrivate.deriveSoftened(index);
                pathPrivate.wipe();
                assert key != null;
                TransactionSignature signature = new TransactionSignature(key.sign(unsigned, null),
                        TransactionSignature.SigHash.BCCFORK, false);
                signatures.add(ScriptBuilder.createInputScript(signature, key).getProgram());
                master.wipe();
                key.wipe();
            }
            tx.signWithSignatures(signatures);
            assert tx.verifySignatures();
        }
        return txs;
    }

    public List<Tx> newForkTx(String toAddress, Long amount, List<Out> outs, SplitCoin splitCoin, boolean isNoPrivKey) throws TxBuilderException,
            MnemonicException.MnemonicLengthException {
        List<Tx> txs = TxBuilder.getInstance().buildSplitCoinTxsFromAllAddress(outs, toAddress, Arrays.asList(amount), Arrays.asList(toAddress), splitCoin, isNoPrivKey);
        return txs;
    }

    public List<Tx> newForkTx(String toAddress, Long amount, SplitCoin splitCoin, boolean isNoPrivKey) throws TxBuilderException,
            MnemonicException.MnemonicLengthException {
        List<Out> outs = AbstractDb.hdAccountAddressProvider.getUnspentOutputByBlockNo(splitCoin.getForkBlockHeight(), hdSeedId);
        List<Tx> txs = TxBuilder.getInstance().buildSplitCoinTxsFromAllAddress(outs, toAddress, Arrays.asList(amount), Arrays.asList(toAddress), splitCoin, isNoPrivKey);
        return txs;
    }

    public Tx newTx(String toAddress, Long amount, boolean isSegwitChangeAddress, Long dynamicFeeBase, boolean isNoPrivKey) throws TxBuilderException, MnemonicException
            .MnemonicLengthException {
        return newTx(new String[]{toAddress}, new Long[]{amount}, isSegwitChangeAddress, dynamicFeeBase, isNoPrivKey);
    }


    public Tx newTx(String[] toAddresses, Long[] amounts, boolean isSegwitChangeAddress, Long dynamicFeeBase, boolean isNoPrivKey) throws TxBuilderException,
            MnemonicException.MnemonicLengthException {
        List<Out> outs = AbstractDb.hdAccountAddressProvider.getUnspendOutByHDAccount(hdSeedId);
        Tx tx = TxBuilder.getInstance().buildTxFromAllAddress(outs, getNewChangeAddress(isSegwitChangeAddress), Arrays
                .asList(amounts), Arrays.asList(toAddresses), dynamicFeeBase, isNoPrivKey);
        return tx;
    }

    public List<HDAccountAddress> getSigningAddressesForInputs(List<In> inputs) {
        return AbstractDb.hdAccountAddressProvider.getSigningAddressesForInputs(this.hdSeedId, inputs);
    }

    public DeterministicKey getSegwitSigningPubKey(HDAccountAddress address) {
        DeterministicKey key = deriveAddressKey(address.getPathType(), address.getIndex());
        return key != null && key.toSegwitAddress().equals(address.getAddress()) ? key : null;
    }

    private DeterministicKey deriveAddressKey(AbstractHD.PathType path, int index) {
        byte[] root = branchPub(path);
        if (root == null || root.length != 65) return null;
        try {
            return HDKeyDerivation.createMasterPubKeyFromExtendedBytes(root.clone()).deriveSoftened(index);
        } catch (IllegalArgumentException | HDDerivationException e) {
            return null;
        }
    }

    public boolean isSendFromMe(List<String> addresses) {
        List<HDAccountAddress> hdAccountAddressList = getAddressFromIn(addresses);
        return hdAccountAddressList.size() > 0;
    }

    private List<HDAccountAddress> getAddressFromIn(List<String> addresses) {
        List<HDAccountAddress> hdAccountAddressList = AbstractDb.hdAccountAddressProvider
                .belongAccount(this.hdSeedId, addresses);
        return hdAccountAddressList;
    }

    public void updateIssuedInternalIndex(int index, AbstractHD.PathType pathType) {
        AbstractDb.hdAccountAddressProvider.updateIssuedIndex(this.hdSeedId, pathType,
                index);
    }

    public void updateIssuedExternalIndex(int index, AbstractHD.PathType pathType) {
        AbstractDb.hdAccountAddressProvider.updateIssuedIndex(this.hdSeedId, pathType,
                index);
    }

    public boolean isLegacyMonitoredAccount() {
        // Existing BIP49 rows indicate missing keys, even if neither branch is available.
        return !hasPrivKey() && getInternalPub(AbstractHD.PathType.INTERNAL_BIP49_PATH) == null
                && getExternalPub(AbstractHD.PathType.EXTERNAL_BIP49_PATH) == null
                && allGeneratedInternalAddressCount(AbstractHD.PathType.INTERNAL_BIP49_PATH) == 0
                && allGeneratedExternalAddressCount(AbstractHD.PathType.EXTERNAL_BIP49_PATH) == 0;
    }

    private synchronized String getNewChangeAddress(boolean segwit) {
        if (segwit && isLegacyMonitoredAccount()) segwit = false;
        AbstractHD.PathType path = segwit ? AbstractHD.PathType.INTERNAL_BIP49_PATH : AbstractHD.PathType.INTERNAL_ROOT_PATH;
        return verifiedAddress(path, nextAddressIndex(path));
    }

    private String verifiedAddress(AbstractHD.PathType path, int next) {
        if (next < 0) return null;
        HDAccountAddress address = AbstractDb.hdAccountAddressProvider.addressForPath(hdSeedId, path, next);
        // Verify the stored row against the requested branch, including regular change on legacy accounts.
        if (address == null || address.getPathType() != path || address.getIndex() != next) return null;
        DeterministicKey key = deriveAddressKey(path, next);
        if (key == null || !Arrays.equals(key.getPubKey(), address.getPub())) return null;
        String expected = path.isSegwit() ? key.toSegwitAddress() : key.toAddress();
        return expected.equals(address.getAddress()) ? expected : null;
    }

    public void updateSyncComplete(HDAccountAddress accountAddress) {
        AbstractDb.hdAccountAddressProvider.updateSyncdComplete(this.hdSeedId, accountAddress);
    }

    public int elementCountForBloomFilter() {
        return allGeneratedExternalAddressCount(AbstractHD.PathType.EXTERNAL_ROOT_PATH) * 2 +
                allGeneratedExternalAddressCount(AbstractHD.PathType.EXTERNAL_BIP49_PATH) * 3 +
                AbstractDb.hdAccountAddressProvider.getUnspendOutCountByHDAccountWithPath(getHdSeedId(), AbstractHD.PathType.INTERNAL_ROOT_PATH) +
                AbstractDb.hdAccountAddressProvider .getUnconfirmedSpentOutCountByHDAccountWithPath(getHdSeedId(), AbstractHD.PathType.INTERNAL_ROOT_PATH) +
                AbstractDb.hdAccountAddressProvider.getUnspendOutCountByHDAccountWithPath(getHdSeedId(), AbstractHD.PathType.INTERNAL_BIP49_PATH) +
                AbstractDb.hdAccountAddressProvider .getUnconfirmedSpentOutCountByHDAccountWithPath(getHdSeedId(), AbstractHD.PathType.INTERNAL_BIP49_PATH);
    }

    public void addElementsForBloomFilter(BloomFilter filter) {
        List<byte[]> pubs = AbstractDb.hdAccountAddressProvider.getPubs(this.hdSeedId, AbstractHD
                .PathType.EXTERNAL_ROOT_PATH);
        for (byte[] pub : pubs) {
            filter.insert(pub);
            filter.insert(Utils.sha256hash160(pub));
        }
        pubs = AbstractDb.hdAccountAddressProvider.getPubs(this.hdSeedId, AbstractHD
                .PathType.EXTERNAL_BIP49_PATH);
        for (byte[] pub : pubs) {
            filter.insert(pub);
            // BIP49 puts the public key in the witness. BIP37 matches the data pushed
            // by scriptSig, excluding its one-byte push length.
            byte[] scriptSig = getRedeemScript(pub);
            byte[] redeemScript = Arrays.copyOfRange(scriptSig, 1, scriptSig.length);
            filter.insert(redeemScript);
            filter.insert(Utils.sha256hash160(redeemScript));
        }
        List<Out> outs = AbstractDb.hdAccountAddressProvider.getUnspendOutByHDAccountWithPath
                (getHdSeedId(), AbstractHD.PathType.INTERNAL_ROOT_PATH);
        for (Out out : outs) {
            filter.insert(out.getOutpointData());
        }
        outs = AbstractDb.hdAccountAddressProvider.getUnconfirmedSpentOutByHDAccountWithPath
                (getHdSeedId(), AbstractHD.PathType.INTERNAL_ROOT_PATH);
        for (Out out : outs) {
            filter.insert(out.getOutpointData());
        }
        outs = AbstractDb.hdAccountAddressProvider.getUnspendOutByHDAccountWithPath
                (getHdSeedId(), AbstractHD.PathType.INTERNAL_BIP49_PATH);
        for (Out out : outs) {
            filter.insert(out.getOutpointData());
        }
        outs = AbstractDb.hdAccountAddressProvider.getUnconfirmedSpentOutByHDAccountWithPath
                (getHdSeedId(), AbstractHD.PathType.INTERNAL_BIP49_PATH);
        for (Out out : outs) {
            filter.insert(out.getOutpointData());
        }
    }

    public long getBalance() {
        return balance;
    }

    public boolean isSyncComplete() {
        int unsyncedAddressCount = AbstractDb.hdAccountAddressProvider.unSyncedAddressCount(this.hdSeedId);
        return unsyncedAddressCount == 0;
    }

    public List<Tx> getRecentlyTxsWithConfirmationCntLessThan(int confirmationCnt, int limit) {
        List<Tx> txList = new ArrayList<Tx>();
        Block tip = BlockChain.getInstance().getLastBlock();
        if (tip == null) return txList;
        int blockNo = tip.getBlockNo() - confirmationCnt + 1;
        for (Tx tx : AbstractDb.hdAccountAddressProvider.getRecentlyTxsByAccount(this.hdSeedId, blockNo, limit)) {
            txList.add(tx);
        }
        return txList;
    }

    public Tx buildTx(String changeAddress, List<Long> amounts, List<String> addresses) {
        throw new RuntimeException("use newTx() for hdAccountHot");
    }

    public boolean hasPrivKey() {
        return hasSeed;
    }

    public long getSortTime() {
        return 0;
    }

    public String getEncryptPrivKeyOfDb() {
        return null;
    }

    public String getFullEncryptPrivKeyOfDb() {
        return null;
    }

    protected DeterministicKey getChainRootKey(DeterministicKey accountKey, AbstractHD.PathType
            pathType) {
        return accountKey.deriveSoftened(pathType.getValue());
    }

    protected DeterministicKey getAccount(DeterministicKey master, AbstractHD.PurposePathLevel... purposePathLevels) {
        DeterministicKey purpose = master.deriveHardened(getPurposePathLevel(purposePathLevels).getValue());
        DeterministicKey coinType = purpose.deriveHardened(0);
        DeterministicKey account = coinType.deriveHardened(0);
        purpose.wipe();
        coinType.wipe();
        return account;
    }

    protected DeterministicKey masterKey(CharSequence password) throws MnemonicException
            .MnemonicLengthException {
        long begin = System.currentTimeMillis();
        decryptHDSeed(password);
        DeterministicKey master = HDKeyDerivation.createMasterPrivateKey(hdSeed);
        wipeHDSeed();
        log.info("hdm keychain decrypt time: {}", System.currentTimeMillis() - begin);
        return master;
    }

    protected void decryptHDSeed(CharSequence password) throws MnemonicException
            .MnemonicLengthException {
        if (hdSeedId < 0 || password == null) {
            return;
        }
        String encryptedHDSeed = getEncryptedHDSeed();
        if (!Utils.isEmpty(encryptedHDSeed)) {
            hdSeed = new EncryptedData(encryptedHDSeed).decrypt(password);
        }
    }

    public void decryptMnemonicSeed(CharSequence password) throws KeyCrypterException {
        if (hdSeedId < 0) {
            return;
        }
        String encrypted = getEncryptedMnemonicSeed();
        if (!Utils.isEmpty(encrypted)) {
            mnemonicSeed = new EncryptedData(encrypted).decrypt(password);
        }
    }

    public List<String> getSeedWords(CharSequence password) throws MnemonicException.MnemonicLengthException, EncryptionException,
            MnemonicException.MnemonicWordException, MnemonicException.MnemonicChecksumException {
        decryptMnemonicSeed(password);
        List<String> words = mnemonicCode.toMnemonic(mnemonicSeed);
        String validFirstAddress = getValidFirstAddress(words);
        String dbFirstAddress = getFirstAddressFromDb();
        if (!validFirstAddress.equals(dbFirstAddress)) {
            wipeMnemonicSeed();
            throw new EncryptionException();
        }
        wipeMnemonicSeed();
        return words;
    }

    public boolean checkWithPassword(CharSequence password) {
        if (!hasPrivKey()) {
            return true;
        }
        try {
            decryptHDSeed(password);
            decryptMnemonicSeed(password);
            byte[] hdCopy = Arrays.copyOf(hdSeed, hdSeed.length);
            boolean hdSeedSafe = Utils.compareString(getFirstAddressFromDb(),
                    getFirstAddressFromSeed(null, AbstractHD.PurposePathLevel.Normal));
            boolean mnemonicSeedSafe = Arrays.equals(seedFromMnemonic(mnemonicCode, mnemonicSeed), hdCopy);
            Utils.wipeBytes(hdCopy);
            wipeHDSeed();
            wipeMnemonicSeed();
            return hdSeedSafe && mnemonicSeedSafe;
        } catch (Exception e) {
            e.printStackTrace();
            return false;
        }
    }

    protected String getFirstAddressFromSeed(CharSequence password, AbstractHD.PurposePathLevel... purposePathLevels) {
        DeterministicKey key = getExternalKey(0, password, purposePathLevels);
        String address = Utils.toAddress(key.getPubKeyHash());
        key.wipe();
        return address;
    }

    public DeterministicKey getExternalKey(int index, CharSequence password, AbstractHD.PurposePathLevel... purposePathLevels) {
        try {
            DeterministicKey master = masterKey(password);
            DeterministicKey accountKey = getAccount(master,purposePathLevels);
            DeterministicKey externalChainRoot = getChainRootKey(accountKey, AbstractHD.PathType
                    .EXTERNAL_ROOT_PATH);
            DeterministicKey key = externalChainRoot.deriveSoftened(index);
            master.wipe();
            accountKey.wipe();
            externalChainRoot.wipe();
            return key;
        } catch (KeyCrypterException e) {
            throw new PasswordException(e);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public DeterministicKey getInternalKey(int index, CharSequence password) {
        try {
            DeterministicKey master = masterKey(password);
            DeterministicKey accountKey = getAccount(master);
            DeterministicKey externalChainRoot = getChainRootKey(accountKey, AbstractHD.PathType
                    .INTERNAL_ROOT_PATH);
            DeterministicKey key = externalChainRoot.deriveSoftened(index);
            master.wipe();
            accountKey.wipe();
            externalChainRoot.wipe();
            return key;
        } catch (KeyCrypterException e) {
            throw new PasswordException(e);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public String xPubB58(CharSequence password, AbstractHD.PurposePathLevel... purposePathLevels) throws MnemonicException
            .MnemonicLengthException {
        DeterministicKey master = masterKey(password);
        DeterministicKey purpose = master.deriveHardened(getPurposePathLevel(purposePathLevels).getValue());
        DeterministicKey coinType = purpose.deriveHardened(0);
        DeterministicKey account = coinType.deriveHardened(0);
        String xpub = account.serializePubB58();
        master.wipe();
        purpose.wipe();
        coinType.wipe();
        account.wipe();
        return xpub;
    }

    protected void wipeHDSeed() {
        if (hdSeed == null) {
            return;
        }
        Utils.wipeBytes(hdSeed);
    }

    protected void wipeMnemonicSeed() {
        if (mnemonicSeed == null) {
            return;
        }
        Utils.wipeBytes(mnemonicSeed);
    }

    public int getHdSeedId() {
        return hdSeedId;
    }

    public static final byte[] seedFromMnemonic(MnemonicCode mnemonicCode, byte[] mnemonicSeed) throws MnemonicException
            .MnemonicLengthException {
        return mnemonicCode.toSeed(mnemonicCode.toMnemonic(mnemonicSeed), "");
    }

    public boolean isFromXRandom() {
        return isFromXRandom;
    }

    public void setIsSegwit(boolean isSegwit) {
        this.isSegwit = isSegwit;
    }

    public static class HDAccountAddress {
        private String address;
        private byte[] pub;
        private int index;
        private AbstractHD.PathType pathType;
        private boolean isSyncedComplete;
        private boolean isIssued;
        private long balance;


        private int hdAccountId;

        public HDAccountAddress(byte[] pub, AbstractHD.PathType pathType, int index, boolean
                isSyncedComplete, int hdAccountId) {

            this(((pathType == AbstractHD.PathType.EXTERNAL_ROOT_PATH || pathType == AbstractHD.PathType.INTERNAL_ROOT_PATH )
                            ? Utils.toAddress(Utils.sha256hash160(pub)) :
                    Utils.toSegwitAddress(Utils.sha256hash160(pub))),
                    pub, pathType, index, false, isSyncedComplete, hdAccountId);

        }

        public HDAccountAddress(String address, byte[] pub, AbstractHD.PathType pathType, int
                index, boolean isIssued, boolean isSyncedComplete, int hdAccountId) {
            this.pub = pub;
            this.address = address;
            this.pathType = pathType;
            this.index = index;
            this.isIssued = isIssued;
            this.isSyncedComplete = isSyncedComplete;
            this.hdAccountId = hdAccountId;
        }

        public String getAddress() {
            return address;
        }

        public byte[] getPub() {
            return pub;
        }

        public int getIndex() {
            return index;
        }

        public AbstractHD.PathType getPathType() {
            return pathType;
        }

        public boolean isIssued() {
            return isIssued;
        }

        public boolean isSyncedComplete() {
            return isSyncedComplete;
        }

        public void setIssued(boolean isIssued) {
            this.isIssued = isIssued;
        }

        public void setSyncedComplete(boolean isSynced) {
            this.isSyncedComplete = isSynced;
        }

        public int getHdAccountId() {
            return hdAccountId;
        }

        public void setHdAccountId(int hdAccountId) {
            this.hdAccountId = hdAccountId;
        }

        public long getBalance() {
            this.balance = AbstractDb.txProvider.getConfirmedBalanceWithAddress(getAddress())
                    + this.calculateUnconfirmedBalance();
            return balance;
        }

        private long calculateUnconfirmedBalance() {
            long balance = 0;

            List<Tx> txs = AbstractDb.txProvider.getUnconfirmedTxWithAddress(this.address);
            Collections.sort(txs);

            Set<byte[]> invalidTx = new HashSet<byte[]>();
            Set<OutPoint> spentOut = new HashSet<OutPoint>();
            Set<OutPoint> unspendOut = new HashSet<OutPoint>();

            for (int i = txs.size() - 1; i >= 0; i--) {
                Set<OutPoint> spent = new HashSet<OutPoint>();
                Tx tx = txs.get(i);

                Set<byte[]> inHashes = new HashSet<byte[]>();
                for (In in : tx.getIns()) {
                    spent.add(new OutPoint(in.getPrevTxHash(), in.getPrevOutSn()));
                    inHashes.add(in.getPrevTxHash());
                }

                if (tx.getBlockNo() == Tx.TX_UNCONFIRMED
                        && (Utils.isIntersects(spent, spentOut) || Utils.isIntersects(inHashes, invalidTx))) {
                    invalidTx.add(tx.getTxHash());
                    continue;
                }

                spentOut.addAll(spent);
                for (Out out : tx.getOuts()) {
                    if (Utils.compareString(this.getAddress(), out.getOutAddress())) {
                        unspendOut.add(new OutPoint(tx.getTxHash(), out.getOutSn()));
                        balance += out.getOutValue();
                    }
                }
                spent.clear();
                spent.addAll(unspendOut);
                spent.retainAll(spentOut);
                for (OutPoint o : spent) {
                    Tx tx1 = AbstractDb.txProvider.getTxDetailByTxHash(o.getTxHash());
                    unspendOut.remove(o);
                    for (Out out : tx1.getOuts()) {
                        if (out.getOutSn() == o.getOutSn()) {
                            balance -= out.getOutValue();
                        }
                    }
                }
            }
            return balance;
        }

    }

    public static final boolean checkDuplicated(byte[] ex, byte[] in) {
        return AbstractDb.hdAccountProvider.isPubExist(ex, in);
    }

    public static class DuplicatedHDAccountException extends RuntimeException {

    }

    public List<HDAccountAddress> getHdHotAddresses(int page, AbstractHD.PathType pathType, CharSequence password) {
        ArrayList<HDAccountAddress> addresses = new ArrayList<HDAccountAddress>();
        try {
            DeterministicKey master = masterKey(password);
            DeterministicKey accountKey = getAccount(master, AbstractHD.PurposePathLevel.Normal);
            DeterministicKey pathTypeKey = getChainRootKey(accountKey, pathType);
            for (int i = (page - 1) * 10; i < page * 10; i++) {
                DeterministicKey key = pathTypeKey.deriveSoftened(i);
                HDAccountAddress hdAccountAddress = new HDAccountAddress(key.toAddress(), key.getPubKeyExtended(), pathType, i, false, true, hdSeedId);
                if (hdAccountAddress != null) {
                    addresses.add(hdAccountAddress);
                }
            }
            master.wipe();
            accountKey.wipe();
            pathTypeKey.wipe();
            return addresses;
        } catch (KeyCrypterException e) {
            throw new PasswordException(e);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

}
