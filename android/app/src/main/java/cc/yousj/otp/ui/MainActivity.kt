package cc.yousj.otp.ui

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.webkit.JavascriptInterface
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import cc.yousj.otp.totp.Otp
import cc.yousj.otp.vault.Account
import cc.yousj.otp.vault.Envelope
import cc.yousj.otp.vault.VaultData
import cc.yousj.otp.vault.VaultStore
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * Yousj OTP 安卓版 v2.3.0：WebView 套壳真液态玻璃（assets/index.html：
 * backdrop-filter blur+saturate + SVG feDisplacementMap 折射 + 淡黄→经典黄渐变）。
 * 原生层只管加密库存储（vault.json，与桌面/插件同格式）、复制、分享、文件选择；
 * 无主密码打开直接用（本地内部材料加密；旧主密码库首次迁移一次）。
 */
class MainActivity : Activity() {

    private lateinit var store: VaultStore
    private var webView: WebView? = null
    private var fileCallback: ValueCallback<Array<Uri>>? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = VaultStore(File(filesDir, "vault.json"))
        if (!store.exists()) {
            store.setup(LOCAL_KEY_MATERIAL, VaultData())
            migrateLegacy(); showWeb()
        } else try {
            store.unlock(LOCAL_KEY_MATERIAL)
            migrateLegacy(); showWeb()
        } catch (e: Exception) {
            showLegacyMigration()
        }
    }

    /* ---------- WebView 主界面 ---------- */
    private fun showWeb() {
        val wv = WebView(this)
        webView = wv
        wv.setBackgroundColor(Color.parseColor("#131209"))
        wv.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = true
            allowContentAccess = true
            mediaPlaybackRequiresUserGesture = false
            cacheMode = WebSettings.LOAD_NO_CACHE
        }
        wv.addJavascriptInterface(Bridge(), "Android")
        wv.webViewClient = WebViewClient()
        wv.webChromeClient = object : WebChromeClient() {
            override fun onShowFileChooser(
                view: WebView?, callback: ValueCallback<Array<Uri>>?,
                params: FileChooserParams?
            ): Boolean {
                fileCallback?.onReceiveValue(null)
                fileCallback = callback
                val intent = params?.createIntent() ?: Intent(Intent.ACTION_GET_CONTENT).apply {
                    type = "*/*"; addCategory(Intent.CATEGORY_OPENABLE)
                }
                return try {
                    startActivityForResult(intent, REQ_FILE); true
                } catch (e: Exception) {
                    fileCallback = null; false
                }
            }
        }
        wv.layoutParams = ViewGroup.LayoutParams(-1, -1)
        setContentView(wv)
        wv.loadUrl("file:///android_asset/index.html")
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_FILE) {
            val uris = if (resultCode == RESULT_OK && data?.data != null)
                arrayOf(data.data!!) else null
            fileCallback?.onReceiveValue(uris)
            fileCallback = null
        }
    }

    override fun onBackPressed() {
        val wv = webView
        if (wv != null && wv.canGoBack()) wv.goBack() else super.onBackPressed()
    }

    /* ---------- JS 桥：存储 / 复制 / 分享 / 备份 ---------- */
    inner class Bridge {
        @JavascriptInterface
        fun getData(): String = store.data?.toJson()?.toString() ?: "{\"accounts\":[],\"diary\":[]}"

        @JavascriptInterface
        fun saveData(json: String) {
            try {
                val parsed = VaultData.fromJson(JSONObject(json))
                val d = store.data ?: return
                d.accounts.clear(); d.accounts.addAll(parsed.accounts)
                d.diary.clear(); d.diary.addAll(parsed.diary)
                store.save()
            } catch (e: Exception) { /* 坏数据不落盘 */ }
        }

        @JavascriptInterface
        fun copy(text: String) {
            runOnUiThread {
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("otp", text))
            }
        }

        @JavascriptInterface
        fun clipboardText(): String {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            return cm.primaryClip?.takeIf { it.itemCount > 0 }
                ?.getItemAt(0)?.coerceToText(this@MainActivity)?.toString() ?: ""
        }

        /** 导出加密备份信封 JSON；密码留空用内部材料 */
        @JavascriptInterface
        fun exportBackup(password: String): String = try {
            val d = store.data ?: VaultData()
            Envelope.encrypt(d, password.ifEmpty { LOCAL_KEY_MATERIAL }).toString(2)
        } catch (e: Exception) { "" }

        /** 导入备份：成功返回 ok，失败返回错误信息 */
        @JavascriptInterface
        fun importBackup(json: String, password: String): String = try {
            val (imported, _, _) = Envelope.decrypt(
                JSONObject(json), password.ifEmpty { LOCAL_KEY_MATERIAL })
            val d = store.data ?: throw IllegalStateException("库未就绪")
            d.accounts.clear(); d.accounts.addAll(imported.accounts)
            d.diary.clear(); d.diary.addAll(imported.diary)
            store.save()
            "ok"
        } catch (e: Exception) {
            "导入失败：密码不对或文件无效"
        }

        /** 分享备份文本（系统分享面板，可存文件/发微信等） */
        @JavascriptInterface
        fun shareFile(filename: String, content: String) {
            runOnUiThread {
                try {
                    val dir = File(getExternalFilesDir(null), "backup").apply { mkdirs() }
                    File(dir, filename).writeText(content, Charsets.UTF_8)
                } catch (e: Exception) { /* 外部目录不可用就只分享文本 */ }
                val intent = Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_SUBJECT, filename)
                    putExtra(Intent.EXTRA_TEXT, content)
                }
                startActivity(Intent.createChooser(intent, "分享备份文件"))
            }
        }
    }

    /* ---------- 旧主密码库迁移（只出现一次，之后无密码） ---------- */
    private fun showLegacyMigration() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#131209"))
            setPadding(dp(28), dp(72), dp(28), dp(28))
            gravity = Gravity.CENTER_HORIZONTAL
        }
        root.addView(TextView(this).apply {
            text = "Yousj OTP"; textSize = 26f
            setTextColor(Color.parseColor("#f0b429")); gravity = Gravity.CENTER
        })
        root.addView(TextView(this).apply {
            text = "旧版数据迁移：输一次旧主密码，之后打开直接用，不用再输"
            textSize = 13f; setTextColor(Color.parseColor("#e8dfc8"))
            gravity = Gravity.CENTER; setPadding(0, dp(12), 0, dp(28))
        })
        val pw = EditText(this).apply {
            hint = "旧主密码（只输这一次）"
            setTextColor(Color.parseColor("#f5efe0"))
            setHintTextColor(Color.parseColor("#8A7A52"))
            inputType = android.text.InputType.TYPE_CLASS_TEXT or
                    android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        root.addView(pw)
        root.addView(Button(this).apply {
            text = "迁移并进入"
            setOnClickListener {
                try {
                    val old = pw.text.toString()
                    store.unlock(old)
                    store.changePassword(old, LOCAL_KEY_MATERIAL)
                    migrateLegacy(); showWeb()
                } catch (e: Exception) {
                    Toast.makeText(this@MainActivity, "旧主密码不对", Toast.LENGTH_SHORT).show()
                }
            }
        })
        setContentView(root)
    }

    /** v1 明文账号迁移：旧 SharedPreferences 里还有账号时并入，随后清掉旧数据 */
    private fun migrateLegacy() {
        val prefs = getSharedPreferences("otp_accounts", Context.MODE_PRIVATE)
        val s = prefs.getString("list", null) ?: return
        val data = store.data ?: return
        try {
            val arr = JSONArray(s)
            if (arr.length() == 0) return
            var added = 0
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                var p = o.optInt("period", 30).takeIf { it in 10..3600 } ?: 30
                if (p == 15) p = 30
                val secret = Otp.normalizeSecret(o.optString("secret", ""))
                if (secret.isEmpty()) continue
                val rawName = o.optString("name", "")
                val m = Regex("^(.*) \\((.*)\\)$").matchEntire(rawName)
                val issuer = m?.groupValues?.get(1) ?: ""
                val name = m?.groupValues?.get(2) ?: rawName
                data.accounts.add(Account(name = name, issuer = issuer, secret = secret, period = p))
                added++
            }
            if (added > 0) {
                store.save()
                Toast.makeText(this, "已迁移旧版 $added 个账号", Toast.LENGTH_SHORT).show()
            }
            prefs.edit().remove("list").apply()
        } catch (e: Exception) { /* 旧数据损坏就跳过 */ }
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    companion object {
        private const val LOCAL_KEY_MATERIAL = "yousj-otp-local-store-v2.2.1"
        private const val REQ_FILE = 1001
    }
}
