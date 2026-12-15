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

package net.bither.bitherj.qrcode;


import net.bither.bitherj.utils.Utils;

import java.util.List;
import java.util.regex.Pattern;

public class QRCodeTransportPage {
    private static final Pattern PAGE_NUMBER = Pattern.compile("[+-]?[0-9]+");
    private static final Pattern PUBLIC_KEY = Pattern.compile("\\+?(?:0[23][0-9a-fA-F]{64}|04[0-9a-fA-F]{128})");
    private int mCurrentPage;
    private int mSumPage;
    private String mContent;

    public int getCurrentPage() {
        return mCurrentPage;
    }

    public void setCurrentPage(int mCurrentPage) {
        this.mCurrentPage = mCurrentPage;
    }

    public int getSumPage() {
        return mSumPage;
    }

    public void setSumPage(int mSumPage) {
        this.mSumPage = mSumPage;
    }

    public String getContent() {
        return mContent;
    }

    public void setContent(String mContent) {
        this.mContent = mContent;
    }

    public static String qrCodeTransportToString(
            List<QRCodeTransportPage> qrCodeTransportPages) {
        String transportString = "";
        for (QRCodeTransportPage qCodetTransportPage : qrCodeTransportPages) {
            if (!Utils.isEmpty(qCodetTransportPage.getContent())) {
                transportString = transportString
                        + qCodetTransportPage.getContent();
            }
        }
        return QRCodeUtil.decodeQrCodeString(transportString);
    }

    public static QRCodeTransportPage formatQrCodeTransport(String text) {
        if (!QRCodeUtil.verifyBitherQRCode(text)) {
            return null;
        }
        QRCodeTransportPage qrCodetTransportPage = new QRCodeTransportPage();
        String[] strArray = QRCodeUtil.splitString(text);
        if (strArray.length == 0 || (strArray.length == 1 && Utils.isInteger(strArray[0]))) return null;
        if (strArray.length >= 2 && PAGE_NUMBER.matcher(strArray[0]).matches()
                && PAGE_NUMBER.matcher(strArray[1]).matches()) {
            if (strArray[0].startsWith("-") || strArray[1].startsWith("-")) return null;
            int lastPage;
            int currentPage;
            try {
                lastPage = Integer.parseInt(strArray[0]);
                currentPage = Integer.parseInt(strArray[1]);
            } catch (NumberFormatException e) {
                // Legacy unpaged lists can start with two public keys made entirely of digits.
                for (String field : strArray) {
                    if (!PUBLIC_KEY.matcher(field).matches()) return null;
                }
                qrCodetTransportPage.setContent(text);
                return qrCodetTransportPage;
            }
            if (lastPage == Integer.MAX_VALUE || currentPage > lastPage) return null;
            int length = strArray[0].length() + strArray[1].length() + 2;
            if (length >= text.length()) return null;
            qrCodetTransportPage.setSumPage(lastPage + 1);
            qrCodetTransportPage.setCurrentPage(currentPage);
            qrCodetTransportPage.setContent(text.substring(length));
        } else {
            qrCodetTransportPage.setContent(text);
        }
        return qrCodetTransportPage;
    }


}
