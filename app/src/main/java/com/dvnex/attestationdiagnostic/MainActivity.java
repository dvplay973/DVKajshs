package com.dvnex.attestationdiagnostic;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.Build;
import android.os.Bundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.math.BigInteger;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;


/**
 * Local-only Android Key Attestation diagnostic.
 * It never exports private keys or sends certificates/data over the network.
 */
public final class MainActivity extends Activity {
    private static final String ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17";
    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private TextView reportView;
    private Button runButton;
    private Button copyButton;
    private String lastReport = "Nenhum teste executado.";

    @Override
    public void onCreate(Bundle state) {
        super.onCreate(state);
        buildUi();
    }

    @Override
    protected void onDestroy() {
        executor.shutdown();
        super.onDestroy();
    }

    private void buildUi() {
        int pad = dp(18);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, pad);
        root.setBackgroundColor(0xFFF5F7FA);

        TextView title = new TextView(this);
        title.setText("DVNex Attestation Diagnostic");
        title.setTextSize(22);
        title.setTextColor(0xFF132238);
        title.setTypeface(null, 1);
        root.addView(title, new LinearLayout.LayoutParams(-1, -2));

        TextView subtitle = new TextView(this);
        subtitle.setText("Diagnóstico local do Android Keystore / KeyMint. Execute uma vez no One UI e outra no OneOS Guest.");
        subtitle.setTextSize(14);
        subtitle.setTextColor(0xFF526174);
        LinearLayout.LayoutParams subLp = new LinearLayout.LayoutParams(-1, -2);
        subLp.topMargin = dp(8);
        subLp.bottomMargin = dp(14);
        root.addView(subtitle, subLp);

        runButton = new Button(this);
        runButton.setText("Executar diagnóstico");
        root.addView(runButton, new LinearLayout.LayoutParams(-1, -2));

        copyButton = new Button(this);
        copyButton.setText("Copiar relatório");
        copyButton.setEnabled(false);
        root.addView(copyButton, new LinearLayout.LayoutParams(-1, -2));

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        LinearLayout.LayoutParams scrollLp = new LinearLayout.LayoutParams(-1, 0, 1f);
        scrollLp.topMargin = dp(12);
        root.addView(scroll, scrollLp);

        reportView = new TextView(this);
        reportView.setText(lastReport + "\n\nO teste cria uma chave EC temporária com desafio aleatório, lê a cadeia de atestação e apaga a chave ao terminar.");
        reportView.setTextSize(13);
        reportView.setTextColor(0xFF182536);
        reportView.setTextIsSelectable(true);
        reportView.setPadding(dp(12), dp(12), dp(12), dp(12));
        reportView.setBackgroundColor(0xFFFFFFFF);
        scroll.addView(reportView);

        TextView foot = new TextView(this);
        foot.setText("Sem permissões de rede. Não verifica o veredito Play Integrity e não modifica root, bootloader ou partições.");
        foot.setTextSize(12);
        foot.setTextColor(0xFF687789);
        LinearLayout.LayoutParams footLp = new LinearLayout.LayoutParams(-1, -2);
        footLp.topMargin = dp(10);
        root.addView(foot, footLp);

        setContentView(root);

        runButton.setOnClickListener(v -> startDiagnostic());
        copyButton.setOnClickListener(v -> copyReport());
    }

    private void startDiagnostic() {
        runButton.setEnabled(false);
        copyButton.setEnabled(false);
        reportView.setText("Executando…\n\nO Android Keystore está gerando uma chave de teste e solicitando a atestação.");
        executor.execute(() -> {
            String result = runKeyAttestation();
            runOnUiThread(() -> {
                lastReport = result;
                reportView.setText(result);
                runButton.setEnabled(true);
                copyButton.setEnabled(true);
            });
        });
    }

    private String runKeyAttestation() {
        String alias = "dvnex_attest_" + UUID.randomUUID().toString().replace("-", "");
        byte[] challenge = new byte[32];
        new SecureRandom().nextBytes(challenge);
        KeyStore keyStore = null;
        boolean keyCreated = false;
        StringBuilder out = new StringBuilder();
        out.append("DVNEX ATTESTATION DIAGNOSTIC\n");
        out.append("Horário: ").append(new Date()).append('\n');
        out.append("Fabricante/modelo: ").append(safe(Build.MANUFACTURER)).append(" / ").append(safe(Build.MODEL)).append('\n');
        out.append("Android: ").append(Build.VERSION.RELEASE).append(" (API ").append(Build.VERSION.SDK_INT).append(")\n");
        out.append("Patch de segurança: ").append(safe(Build.VERSION.SECURITY_PATCH)).append("\n\n");
        out.append("ESCOPO: atestação de chave Android; não é um veredito Play Integrity.\n");
        out.append("Privacidade: desafio aleatório não exibido; nenhuma chave privada/certificado é enviado.\n\n");

        try {
            keyStore = KeyStore.getInstance("AndroidKeyStore");
            keyStore.load(null);

            KeyPairGenerator generator = KeyPairGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                    alias, KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                    .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge(challenge)
                    .build();
            generator.initialize(spec);
            generator.generateKeyPair();
            keyCreated = true;
            out.append("Geração da chave: SUCESSO\n");

            Certificate[] chain = keyStore.getCertificateChain(alias);
            if (chain == null || chain.length == 0) {
                out.append("Cadeia de certificados: AUSENTE\n");
                out.append("Interpretação: o provedor não retornou uma cadeia de atestação para esta chave.\n");
                cleanupTemporaryKey(alias, keyStore, out);
                keyCreated = false;
                return out.toString();
            }

            out.append("Certificados recebidos: ").append(chain.length).append('\n');
            ChainCheck chainCheck = checkChain(chain);
            out.append("Validade temporal dos certificados: ").append(chainCheck.validityOk ? "OK" : "FALHOU/INDETERMINADA").append('\n');
            out.append("Assinaturas entre certificados adjacentes: ")
                    .append(chain.length < 2 ? "N/A (apenas um certificado)" : (chainCheck.linksOk ? "OK" : "FALHOU/INDETERMINADA"))
                    .append('\n');
            out.append("Âncora raiz oficial: NÃO VERIFICADA por este app (exige validar contra raízes confiáveis e estado de revogação atual).\n\n");

            if (!(chain[0] instanceof X509Certificate)) {
                out.append("Certificado folha: tipo inesperado; não é X.509.\n");
                cleanupTemporaryKey(alias, keyStore, out);
                keyCreated = false;
                return out.toString();
            }
            X509Certificate leaf = (X509Certificate) chain[0];
            byte[] extension = leaf.getExtensionValue(ATTESTATION_OID);
            if (extension == null) {
                out.append("Extensão Android Key Attestation: AUSENTE\n");
                out.append("Interpretação: a cadeia recebida não contém a extensão de atestação Android esperada.\n");
                cleanupTemporaryKey(alias, keyStore, out);
                keyCreated = false;
                return out.toString();
            }

            AttestationData data = parseAttestation(extension);
            out.append("Extensão Android Key Attestation: ENCONTRADA\n");
            out.append("Challenge corresponde ao teste: ").append(Arrays.equals(challenge, data.challenge) ? "SIM" : "NÃO").append('\n');
            out.append("Versão da atestação: ").append(data.attestationVersion).append('\n');
            out.append("Nível da atestação: ").append(securityLevel(data.attestationSecurityLevel)).append('\n');
            out.append("Versão KeyMint/Keymaster: ").append(data.keyMintVersion).append('\n');
            out.append("Nível KeyMint/Keymaster: ").append(securityLevel(data.keyMintSecurityLevel)).append('\n');
            out.append("RootOfTrust encontrado em: ").append(data.rootInHardware ? "hardwareEnforced" : (data.rootInSoftware ? "softwareEnforced" : "não encontrado")).append('\n');
            if (data.root != null) {
                out.append("deviceLocked: ").append(data.root.deviceLocked == null ? "não informado" : data.root.deviceLocked.toString()).append('\n');
                out.append("verifiedBootState: ").append(bootState(data.root.verifiedBootState)).append('\n');
                out.append("SHA-256(verifiedBootKey): ").append(data.root.verifiedBootKey == null ? "não informado" : sha256(data.root.verifiedBootKey)).append('\n');
                out.append("SHA-256(verifiedBootHash): ").append(data.root.verifiedBootHash == null ? "não informado" : sha256(data.root.verifiedBootHash)).append('\n');
            }
            out.append("OS version (valor ASN.1): ").append(data.osVersion == null ? "não informado" : data.osVersion).append('\n');
            out.append("OS patch level: ").append(data.osPatchLevel == null ? "não informado" : formatPatch(data.osPatchLevel)).append('\n');
            out.append("Vendor patch level: ").append(data.vendorPatchLevel == null ? "não informado" : formatPatch(data.vendorPatchLevel)).append('\n');
            out.append("Boot patch level: ").append(data.bootPatchLevel == null ? "não informado" : formatPatch(data.bootPatchLevel)).append("\n\n");
            out.append("LEITURA PRELIMINAR\n");
            if (data.root == null) {
                out.append("Não foi possível ler RootOfTrust. Não tire conclusão sobre bootloader/Verified Boot.\n");
            } else if (Boolean.FALSE.equals(data.root.deviceLocked) || Integer.valueOf(2).equals(data.root.verifiedBootState)) {
                out.append("Os campos indicam estado de boot não verificado/desbloqueado (ORANGE/UNVERIFIED).\n");
            } else if (Boolean.TRUE.equals(data.root.deviceLocked) && Integer.valueOf(0).equals(data.root.verifiedBootState)) {
                out.append("Os campos indicam bootloader bloqueado e Verified Boot GREEN. Isso é um sinal favorável, mas não prova elegibilidade no Play Integrity.\n");
            } else {
                out.append("Estado de boot diferente do caso GREEN/ORANGE; interpretar os campos acima com cautela.\n");
            }
            out.append("Atenção: mesmo uma atestação válida de chave não equivale ao MEETS_DEVICE_INTEGRITY.\n");
        } catch (Throwable t) {
            out.append("RESULTADO DO TESTE: ERRO\n");
            out.append("Classe: ").append(t.getClass().getName()).append('\n');
            String message = t.getMessage();
            if (message != null && !message.trim().isEmpty()) {
                out.append("Mensagem: ").append(message.replace('\n', ' ').replace('\r', ' ')).append('\n');
            }
            out.append("Isso pode indicar falta de suporte à atestação, política do sistema ou falha do serviço KeyMint/Keystore.\n");
        } finally {
            if (keyCreated && keyStore != null) {
                try {
                    keyStore.deleteEntry(alias);
                    out.append("\nChave temporária: removida do Android Keystore.\n");
                } catch (Exception cleanupError) {
                    out.append("\nAVISO: não foi possível remover a chave temporária: ")
                            .append(cleanupError.getClass().getSimpleName()).append('\n');
                }
            }
        }
        out.append("\nLimitação: este relatório não valida a raiz contra a lista oficial de confiança do Google nem consulta revogação. Ele é um diagnóstico local dos dados emitidos pelo sistema.\n");
        return out.toString();
    }

    private static void cleanupTemporaryKey(String alias, KeyStore keyStore, StringBuilder out) {
        try {
            keyStore.deleteEntry(alias);
            out.append("Chave temporária: removida do Android Keystore.\n");
        } catch (Exception cleanupError) {
            out.append("AVISO: não foi possível remover a chave temporária: ")
                    .append(cleanupError.getClass().getSimpleName()).append('\n');
        }
    }

    private void copyReport() {
        ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        clipboard.setPrimaryClip(ClipData.newPlainText("DVNex attestation report", lastReport));
        reportView.setText(lastReport + "\n\nRelatório copiado para a área de transferência.");
    }

    private static ChainCheck checkChain(Certificate[] chain) {
        ChainCheck result = new ChainCheck();
        result.validityOk = true;
        result.linksOk = chain.length > 0;
        for (Certificate certificate : chain) {
            if (!(certificate instanceof X509Certificate)) {
                result.validityOk = false;
                result.linksOk = false;
                continue;
            }
            X509Certificate cert = (X509Certificate) certificate;
            try {
                cert.checkValidity();
            } catch (Exception e) {
                result.validityOk = false;
            }
        }
        for (int i = 0; i < chain.length - 1; i++) {
            try {
                X509Certificate child = (X509Certificate) chain[i];
                X509Certificate issuer = (X509Certificate) chain[i + 1];
                if (!child.getIssuerX500Principal().equals(issuer.getSubjectX500Principal())) {
                    result.linksOk = false;
                    continue;
                }
                child.verify(issuer.getPublicKey());
            } catch (Exception e) {
                result.linksOk = false;
            }
        }
        return result;
    }

    private static AttestationData parseAttestation(byte[] extensionValue) throws Exception {
        DerNode outer = Der.read(extensionValue, 0, extensionValue.length);
        if (outer.tagClass != 0 || outer.tagNumber != 4) throw new IllegalArgumentException("Extensão não está encapsulada em OCTET STRING");
        DerNode description = Der.read(outer.value, 0, outer.value.length);
        if (description.tagClass != 0 || description.tagNumber != 16) throw new IllegalArgumentException("KeyDescription não é SEQUENCE");
        List<DerNode> fields = Der.children(description);
        if (fields.size() < 8) throw new IllegalArgumentException("KeyDescription incompleta");

        AttestationData data = new AttestationData();
        data.attestationVersion = Der.integer(fields.get(0));
        data.attestationSecurityLevel = Der.integer(fields.get(1));
        data.keyMintVersion = Der.integer(fields.get(2));
        data.keyMintSecurityLevel = Der.integer(fields.get(3));
        data.challenge = Der.octets(fields.get(4));

        AuthorizationFields software = parseAuthorization(fields.get(6));
        AuthorizationFields hardware = parseAuthorization(fields.get(7));
        if (hardware.root != null) {
            data.root = hardware.root;
            data.rootInHardware = true;
        } else if (software.root != null) {
            data.root = software.root;
            data.rootInSoftware = true;
        }
        data.osVersion = firstNotNull(hardware.osVersion, software.osVersion);
        data.osPatchLevel = firstNotNull(hardware.osPatchLevel, software.osPatchLevel);
        data.vendorPatchLevel = firstNotNull(hardware.vendorPatchLevel, software.vendorPatchLevel);
        data.bootPatchLevel = firstNotNull(hardware.bootPatchLevel, software.bootPatchLevel);
        return data;
    }

    private static AuthorizationFields parseAuthorization(DerNode list) throws Exception {
        AuthorizationFields fields = new AuthorizationFields();
        for (DerNode field : Der.children(list)) {
            if (field.tagClass != 2) continue;
            DerNode inner;
            try {
                inner = Der.read(field.value, 0, field.value.length);
            } catch (Exception ignored) {
                continue;
            }
            if (field.tagNumber == 704 && inner.tagNumber == 16) {
                fields.root = parseRoot(inner);
            } else if (field.tagNumber == 705) {
                fields.osVersion = Der.integer(inner);
            } else if (field.tagNumber == 706) {
                fields.osPatchLevel = Der.integer(inner);
            } else if (field.tagNumber == 718) {
                fields.vendorPatchLevel = Der.integer(inner);
            } else if (field.tagNumber == 719) {
                fields.bootPatchLevel = Der.integer(inner);
            }
        }
        return fields;
    }

    private static RootTrust parseRoot(DerNode rootSequence) throws Exception {
        List<DerNode> values = Der.children(rootSequence);
        if (values.size() < 3) throw new IllegalArgumentException("RootOfTrust incompleto");
        RootTrust root = new RootTrust();
        root.verifiedBootKey = Der.octets(values.get(0));
        root.deviceLocked = Der.bool(values.get(1));
        root.verifiedBootState = Der.integer(values.get(2));
        if (values.size() > 3 && values.get(3).tagNumber == 4) root.verifiedBootHash = Der.octets(values.get(3));
        return root;
    }

    private static Integer firstNotNull(Integer a, Integer b) { return a != null ? a : b; }
    private static String securityLevel(Integer level) {
        if (level == null) return "não informado";
        switch (level) {
            case 0: return "Software (0)";
            case 1: return "Trusted Environment / TEE (1)";
            case 2: return "StrongBox (2)";
            default: return "desconhecido (" + level + ")";
        }
    }
    private static String bootState(Integer state) {
        if (state == null) return "não informado";
        switch (state) {
            case 0: return "Verified / GREEN (0)";
            case 1: return "SelfSigned / YELLOW (1)";
            case 2: return "Unverified / ORANGE (2)";
            case 3: return "Failed / RED (3)";
            default: return "desconhecido (" + state + ")";
        }
    }
    private static String formatPatch(Integer value) {
        String s = String.format(Locale.US, "%08d", value);
        if (s.length() == 8) return s.substring(0, 4) + "-" + s.substring(4, 6) + "-" + s.substring(6, 8);
        return value.toString();
    }
    private static String sha256(byte[] input) throws Exception {
        byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(input);
        StringBuilder out = new StringBuilder();
        for (byte b : digest) out.append(String.format(Locale.US, "%02X", b));
        return out.toString();
    }
    private static String safe(String value) { return value == null || value.isEmpty() ? "não informado" : value; }
    private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }

    private static final class AttestationData {
        Integer attestationVersion, attestationSecurityLevel, keyMintVersion, keyMintSecurityLevel;
        byte[] challenge;
        RootTrust root;
        boolean rootInHardware, rootInSoftware;
        Integer osVersion, osPatchLevel, vendorPatchLevel, bootPatchLevel;
    }
    private static final class AuthorizationFields {
        RootTrust root;
        Integer osVersion, osPatchLevel, vendorPatchLevel, bootPatchLevel;
    }
    private static final class RootTrust {
        byte[] verifiedBootKey, verifiedBootHash;
        Boolean deviceLocked;
        Integer verifiedBootState;
    }
    private static final class ChainCheck {
        boolean validityOk, linksOk;
    }

    /** Small strict DER reader for the Android Key Attestation extension. */
    private static final class Der {
        final int tagClass;
        final boolean constructed;
        final int tagNumber;
        final byte[] value;

        Der(int tagClass, boolean constructed, int tagNumber, byte[] value) {
            this.tagClass = tagClass;
            this.constructed = constructed;
            this.tagNumber = tagNumber;
            this.value = value;
        }

        static DerNode read(byte[] data, int start, int limit) throws Exception {
            return DerNode.read(data, start, limit);
        }
        static List<DerNode> children(DerNode parent) throws Exception {
            List<DerNode> out = new ArrayList<>();
            int offset = 0;
            while (offset < parent.value.length) {
                DerNode n = read(parent.value, offset, parent.value.length);
                if (n.nextOffset <= offset) throw new IllegalArgumentException("DER sem avanço");
                out.add(n);
                offset = n.nextOffset;
            }
            if (offset != parent.value.length) throw new IllegalArgumentException("DER com comprimento inválido");
            return out;
        }
        static int integer(DerNode node) {
            if (node.tagClass != 0 || (node.tagNumber != 2 && node.tagNumber != 10)) throw new IllegalArgumentException("INTEGER/ENUMERATED esperado");
            return new BigInteger(node.value).intValue();
        }
        static byte[] octets(DerNode node) {
            if (node.tagClass != 0 || node.tagNumber != 4) throw new IllegalArgumentException("OCTET STRING esperado");
            return node.value;
        }
        static Boolean bool(DerNode node) {
            if (node.tagClass != 0 || node.tagNumber != 1 || node.value.length != 1) throw new IllegalArgumentException("BOOLEAN esperado");
            return node.value[0] != 0;
        }
    }

    private static final class DerNode {
        final int tagClass, tagNumber, nextOffset;
        final boolean constructed;
        final byte[] value;

        DerNode(int tagClass, boolean constructed, int tagNumber, byte[] value, int nextOffset) {
            this.tagClass = tagClass;
            this.constructed = constructed;
            this.tagNumber = tagNumber;
            this.value = value;
            this.nextOffset = nextOffset;
        }

        static DerNode read(byte[] data, int start, int limit) throws Exception {
            if (start < 0 || limit > data.length || start >= limit) throw new IllegalArgumentException("DER truncado");
            int p = start;
            int first = data[p++] & 0xFF;
            int tagClass = (first >>> 6) & 0x03;
            boolean constructed = (first & 0x20) != 0;
            int tagNumber = first & 0x1F;
            if (tagNumber == 0x1F) {
                tagNumber = 0;
                int count = 0;
                int b;
                do {
                    if (p >= limit || count++ > 4) throw new IllegalArgumentException("Tag DER inválida");
                    b = data[p++] & 0xFF;
                    if (tagNumber > (Integer.MAX_VALUE >>> 7)) throw new IllegalArgumentException("Tag DER grande demais");
                    tagNumber = (tagNumber << 7) | (b & 0x7F);
                } while ((b & 0x80) != 0);
            }
            if (p >= limit) throw new IllegalArgumentException("Comprimento DER ausente");
            int lengthByte = data[p++] & 0xFF;
            int length;
            if ((lengthByte & 0x80) == 0) {
                length = lengthByte;
            } else {
                int count = lengthByte & 0x7F;
                if (count == 0 || count > 4 || p + count > limit) throw new IllegalArgumentException("Comprimento DER inválido");
                length = 0;
                for (int i = 0; i < count; i++) {
                    if (length > (Integer.MAX_VALUE >>> 8)) throw new IllegalArgumentException("DER muito grande");
                    length = (length << 8) | (data[p++] & 0xFF);
                }
            }
            if (length < 0 || p + length > limit) throw new IllegalArgumentException("Valor DER truncado");
            byte[] value = Arrays.copyOfRange(data, p, p + length);
            return new DerNode(tagClass, constructed, tagNumber, value, p + length);
        }
    }
}
