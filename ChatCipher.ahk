; ===============================================
; ChatCipher - 微信聊天加密解密工具（合并版）
; 将 Simple 与 UTF8 版本合并，提供编码/解码方式可选
; ===============================================

#Requires AutoHotkey v2.0
#SingleInstance Force

; ===============================================
; 全局配置（可在设置界面修改，持久化到同目录 ini）
; ===============================================
ConfigFile := A_ScriptDir . "\\ChatCipher.ini"
; 默认密钥仅用于占位，建议首次运行后立刻在设置里修改并保存到 ChatCipher.ini
CipherKey := "CHANGE_ME"
DefaultEncodeMode := "UTF-8"       ; 加密输出格式：UTF-8 | UTF-16LE | GBK | ANSI
DefaultDecodeMode := "Auto"         ; 解码默认：Auto/UTF-8/UTF-16LE/GBK/ANSI
ShowTooltipOnStart := true
InputMethod := "Auto"               ; 输入方法：Auto/Clipboard/SendText/Manual

LoadConfig()

; ===============================================
; 算法 - 四种加密格式：UTF-8(字节) / UTF-16LE(按UShort) / GBK(936字节) / ANSI(系统字节)
; 解码与加密完全对称；Auto 模式依次尝试 UTF-16LE、UTF-8、GBK、ANSI
; ===============================================
XorCipher_UTF8(text, key) {
    result := ""
    keyLen := StrLen(key)
    keyIndex := 1

    utf8Bytes := StrToUTF8Bytes(text)
    for byte in utf8Bytes {
        keyChar := SubStr(key, keyIndex, 1)
        keyCode := Ord(keyChar) & 0xFF
        encryptedCode := byte ^ keyCode
        result .= Format("{:02X}", encryptedCode)
        keyIndex++
        if (keyIndex > keyLen)
            keyIndex := 1
    }
    return result
}

XorDecipher_UTF8(cipherText, key) {
    cipherText := SanitizeHex(cipherText, 2)
    keyLen := StrLen(key)
    keyIndex := 1
    textLen := StrLen(cipherText)
    if (Mod(textLen, 2) != 0)
        return cipherText

    decryptedBytes := []
    loop textLen // 2 {
        hexPair := SubStr(cipherText, A_Index * 2 - 1, 2)
        if (!RegExMatch(hexPair, "^[0-9A-Fa-f]{2}$"))
            return cipherText
        charCode := Integer("0x" . hexPair)
        keyChar := SubStr(key, keyIndex, 1)
        keyCode := Ord(keyChar) & 0xFF
        decryptedCode := charCode ^ keyCode
        decryptedBytes.Push(decryptedCode)
        keyIndex++
        if (keyIndex > keyLen)
            keyIndex := 1
    }
    return UTF8BytesToStr(decryptedBytes)
}

; UTF-16LE（中文友好）
XorCipher_UTF16LE(text, key) {
    result := ""
    keyLen := StrLen(key)
    keyIndex := 1
    ; 获取UTF-16LE字单元
    bytes := StrToUTF16LE(text)
    ; 将每2字节组成一个UShort进行异或
    i := 1
    while (i <= bytes.Length) {
        word := bytes[i] | (bytes[i+1] << 8)
        keyChar := SubStr(key, keyIndex, 1)
        keyCode := Ord(keyChar) & 0xFFFF
        enc := word ^ keyCode
        result .= Format("{:04X}", enc)
        keyIndex++
        if (keyIndex > keyLen)
            keyIndex := 1
        i += 2
    }
    return result
}

XorDecipher_UTF16LE(cipherText, key) {
    cipherText := SanitizeHex(cipherText, 4)
    result := ""
    keyLen := StrLen(key)
    keyIndex := 1
    textLen := StrLen(cipherText)
    if (Mod(textLen, 4) != 0)
        return cipherText
    loop textLen // 4 {
        hexPair := SubStr(cipherText, A_Index * 4 - 3, 4)
        if (!RegExMatch(hexPair, "^[0-9A-Fa-f]{4}$"))
            return cipherText
        charCode := Integer("0x" . hexPair)
        keyChar := SubStr(key, keyIndex, 1)
        keyCode := Ord(keyChar) & 0xFFFF
        decryptedCode := charCode ^ keyCode
        result .= Format("{:04X}", decryptedCode)
        keyIndex++
        if (keyIndex > keyLen)
            keyIndex := 1
    }
    ; 将16进制字单元转回字符串
    bytes := []
    i := 1
    while (i <= StrLen(result)) {
        hexWord := SubStr(result, i, 4)
        w := Integer("0x" . hexWord)
        bytes.Push(w & 0xFF)
        bytes.Push((w >> 8) & 0xFF)
        i += 4
    }
    return UTF16LEToStr(bytes)
}

; 兼容辅助解码（用于“编码选择”面板）
XorDecipher_GBK(cipherText, key) {
    cipherText := SanitizeHex(cipherText, 2)
    result := ""
    keyLen := StrLen(key)
    keyIndex := 1
    textLen := StrLen(cipherText)
    if (Mod(textLen, 2) != 0)
        return cipherText
    loop textLen // 2 {
        hexPair := SubStr(cipherText, A_Index * 2 - 1, 2)
        if (!RegExMatch(hexPair, "^[0-9A-Fa-f]{2}$"))
            return cipherText
        charCode := Integer("0x" . hexPair)
        keyChar := SubStr(key, keyIndex, 1)
        keyCode := Ord(keyChar) & 0xFF
        decryptedCode := charCode ^ keyCode
        result .= Format("{:02X}", decryptedCode)
        keyIndex++
        if (keyIndex > keyLen)
            keyIndex := 1
    }
    ; 解出字节后按GBK解码
    bytes := []
    i := 1
    while (i <= StrLen(result)) {
        bytes.Push(Integer("0x" . SubStr(result, i, 2)))
        i += 2
    }
    return BytesToStrByCP(bytes, 936)
}

XorDecipher_ANSI(cipherText, key) {
    cipherText := SanitizeHex(cipherText, 2)
    result := ""
    keyLen := StrLen(key)
    keyIndex := 1
    textLen := StrLen(cipherText)
    if (Mod(textLen, 2) != 0)
        return cipherText
    loop textLen // 2 {
        hexPair := SubStr(cipherText, A_Index * 2 - 1, 2)
        if (!RegExMatch(hexPair, "^[0-9A-Fa-f]{2}$"))
            return cipherText
        charCode := Integer("0x" . hexPair)
        keyChar := SubStr(key, keyIndex, 1)
        keyCode := Ord(keyChar) & 0xFF
        decryptedCode := charCode ^ keyCode
        result .= Format("{:02X}", decryptedCode)
        keyIndex++
        if (keyIndex > keyLen)
            keyIndex := 1
    }
    bytes := []
    i := 1
    while (i <= StrLen(result)) {
        bytes.Push(Integer("0x" . SubStr(result, i, 2)))
        i += 2
    }
    return BytesToStrByCP(bytes, 0)
}

; ========== 字节/字符串 编码转换 ==========

; 字节<->字符串（UTF-8）
StrToUTF8Bytes(str) {
    bytes := []
    ; 使用 AHK v2 内置编码转换：获取UTF-8字节（不含\0）
    byteCount := StrPut(str, "UTF-8") - 1
    buf := Buffer(byteCount + 1, 0)
    StrPut(str, buf, "UTF-8")
    loop byteCount
        bytes.Push(NumGet(buf, A_Index - 1, "UChar"))
    return bytes
}

StrToUTF16LE(str) {
    ; 返回UTF-16LE字节数组（不含\0\0）
    byteCount := (StrPut(str, "UTF-16") - 1) * 2
    buf := Buffer(byteCount + 2, 0)
    StrPut(str, buf, "UTF-16")
    bytes := []
    loop byteCount
        bytes.Push(NumGet(buf, A_Index - 1, "UChar"))
    return bytes
}

UTF8BytesToStr(bytes) {
    ; 将字节数组转为UTF-8缓冲区并附加\0，再按UTF-8读取为Unicode字符串
    buf := Buffer(bytes.Length + 1, 0)
    for i, b in bytes
        NumPut("UChar", b, buf, i - 1)
    return StrGet(buf, "UTF-8")
}

UTF16LEToStr(bytes) {
    buf := Buffer(bytes.Length + 2, 0)
    for i, b in bytes
        NumPut("UChar", b, buf, i - 1)
    return StrGet(buf, "UTF-16")
}

BytesToStrByCP(bytes, codePage) {
    ; codePage: 936=GBK, 0=ANSI
    buf := Buffer(bytes.Length + 1, 0)
    for i, b in bytes
        NumPut("UChar", b, buf, i - 1)
    encName := (codePage = 0) ? "CP0" : ("CP" . codePage)
    return StrGet(buf, encName)
}

; ===============================================
; 统一入口：根据配置进行加/解密
; ===============================================
XorCipher(text, key) {
    switch DefaultEncodeMode {
        case "UTF-8":    return XorCipher_UTF8(text, key)
        case "UTF-16LE": return XorCipher_UTF16LE(text, key)
        case "GBK":      return XorCipher_Generic(text, key, 936)
        case "ANSI":     return XorCipher_Generic(text, key, 0)
        default:          return XorCipher_UTF8(text, key)
    }
}

XorCipher_Generic(text, key, codePage) {
    ; 将文本按指定代码页编码为字节，逐字节异或，输出2位HEX
    bytes := []
    
    ; 尝试使用指定代码页编码，如果失败则回退到UTF-8
    try {
        byteCount := StrPut(text, codePage) - 1
        if (byteCount <= 0) {
            ; 如果无法编码，回退到UTF-8
            return XorCipher_UTF8(text, key)
        }
        buf := Buffer(byteCount + 1, 0)
        StrPut(text, buf, codePage)
        loop byteCount
            bytes.Push(NumGet(buf, A_Index - 1, "UChar"))
    } catch {
        ; 如果编码失败，回退到UTF-8
        return XorCipher_UTF8(text, key)
    }
    
    result := ""
    keyLen := StrLen(key)
    keyIndex := 1
    for b in bytes {
        k := Ord(SubStr(key, keyIndex, 1)) & 0xFF
        enc := b ^ k
        result .= Format("{:02X}", enc)
        keyIndex++
        if (keyIndex > keyLen)
            keyIndex := 1
    }
    return result
}

XorDecipherAuto(cipherText, key) {
    ; 按可能的编码尝试解密；先清洗密文为十六进制并按单位长度裁剪
    san4 := SanitizeHex(cipherText, 4)
    san2 := SanitizeHex(cipherText, 2)
    norm4 := StrUpper(san4)
    norm2 := StrUpper(san2)
    if (StrLen(san4) > 0) {
        r := XorDecipher_UTF16LE(san4, key)
        if (r != san4 && r != "") {
            enc := EncryptByMode(r, key, "UTF-16LE")
            if (StrUpper(enc) = norm4)
                return r
        }
    }
    if (StrLen(san2) > 0) {
        r := XorDecipher_UTF8(san2, key)
        if (r != san2 && r != "") {
            enc := EncryptByMode(r, key, "UTF-8")
            if (StrUpper(enc) = norm2)
                return r
        }
        r := XorDecipher_GBK(san2, key)
        if (r != san2 && r != "") {
            enc := EncryptByMode(r, key, "GBK")
            if (StrUpper(enc) = norm2)
                return r
        }
        r := XorDecipher_ANSI(san2, key)
        if (r != san2 && r != "") {
            enc := EncryptByMode(r, key, "ANSI")
            if (StrUpper(enc) = norm2)
                return r
        }
    }
    return cipherText
}

XorDecipherByMode(cipherText, key, mode) {
    switch mode {
        case "UTF-8":    return XorDecipher_UTF8(cipherText, key)
        case "UTF-16LE": return XorDecipher_UTF16LE(cipherText, key)
        case "Unicode":  return XorDecipher_UTF16LE(cipherText, key) ; 兼容别名
        case "GBK":      return XorDecipher_GBK(cipherText, key)
        case "ANSI":     return XorDecipher_ANSI(cipherText, key)
        case "Simple":   return XorDecipher_UTF8(cipherText, key) ; 兼容老版本“简单编码”
        case "Auto":    return XorDecipherAuto(cipherText, key)
        default:         return XorDecipherAuto(cipherText, key)
    }
}

; 根据指定模式进行加密（用于自动解密的结果校验）
EncryptByMode(text, key, mode) {
    switch mode {
        case "UTF-8":    return XorCipher_UTF8(text, key)
        case "UTF-16LE", "Unicode": return XorCipher_UTF16LE(text, key)
        case "GBK":      return XorCipher_Generic(text, key, 936)
        case "ANSI":     return XorCipher_Generic(text, key, 0)
        default:          return XorCipher_UTF8(text, key)
    }
}

; ===============================================
; UI：编码选择弹窗（用于失败时手动切换）
; ===============================================
ShowEncodingSelection(cipherText, key) {
    global EncodingGui
    try EncodingGui.Destroy()
    EncodingGui := Gui("+Resize", "编码选择 - 解密失败")
    EncodingGui.Add("Text", "x10 y10 w400 Center", "解密失败，请选择编码方式重试")
    EncodingGui.Add("Text", "x10 y40", "密文:")
    EncodingGui.Add("Edit", "x10 y60 w380 h50 +ReadOnly", cipherText)
    EncodingGui.Add("Text", "x10 y120", "选择编码方式:")
    EncodingGui.Add("GroupBox", "x10 y140 w380 h140", "编码方式")
    utf8Radio := EncodingGui.Add("Radio", "x20 y160 Checked", "UTF-8 编码（推荐）")
    unicodeRadio := EncodingGui.Add("Radio", "x20 y180", "Unicode 编码（等效 UTF-16LE）")
    gbkRadio := EncodingGui.Add("Radio", "x20 y200", "GBK 编码（中文优化）")
    ansiRadio := EncodingGui.Add("Radio", "x20 y220", "ANSI 编码")
    simpleRadio := EncodingGui.Add("Radio", "x20 y240", "简单编码（等效 UTF-8）")
    EncodingGui.Add("Text", "x10 y290", "说明：如果解密结果出现乱码，请尝试不同的编码方式")
    tryBtn := EncodingGui.Add("Button", "x10 y320 w100", "尝试解密")
    closeBtn := EncodingGui.Add("Button", "x120 y320 w100", "关闭")
    EncodingGui.Add("Text", "x10 y360", "解密结果:")
    resultEdit := EncodingGui.Add("Edit", "x10 y380 w380 h60 +ReadOnly", "点击'尝试解密'查看结果")
    tryBtn.OnEvent("Click", TryDecryptWithEncoding)
    closeBtn.OnEvent("Click", CloseEncodingDialog)
    TryDecryptWithEncoding(*) {
        selected := "UTF-8"
        if (unicodeRadio.Value)
            selected := "Unicode"
        else if (gbkRadio.Value)
            selected := "GBK"
        else if (ansiRadio.Value)
            selected := "ANSI"
        else if (simpleRadio.Value)
            selected := "Simple"
        ; 选择不同模式时，使用对应单位对原密文进行清洗
        local ct := CipherTextForEncoding
        if (selected = "Unicode")
            ct := SanitizeHex(CipherTextForEncoding, 4)
        else if (selected != "Auto")
            ct := SanitizeHex(CipherTextForEncoding, 2)
        result := XorDecipherByMode(ct, KeyForEncoding, selected)
        if (result != "" && result != CipherTextForEncoding) {
            ; 归一化模式用于回加密校验
            modeForEncrypt := selected
            if (selected = "Unicode")
                modeForEncrypt := "UTF-16LE"
            else if (selected = "Simple")
                modeForEncrypt := "UTF-8"
            encCheck := EncryptByMode(result, KeyForEncoding, modeForEncrypt)
            local normCt := (selected = "Unicode") ? StrUpper(SanitizeHex(CipherTextForEncoding, 4)) : StrUpper(SanitizeHex(CipherTextForEncoding, 2))
            if (StrUpper(encCheck) = normCt) {
                resultEdit.Text := "解密成功 (" . selected . "): " . result
                ToolTip("解密成功！编码方式: " . selected, 200, 200)
                SetTimer(ClearToolTip, -3000)
            } else {
                resultEdit.Text := "解密失败 (" . selected . "): 校验未通过，可能密钥或编码不匹配"
            }
        } else {
            resultEdit.Text := "解密失败 (" . selected . "): 无法解密或结果为空"
        }
    }
    CloseEncodingDialog(*) {
        EncodingGui.Destroy()
    }
    global CipherTextForEncoding := cipherText
    global KeyForEncoding := key
    EncodingGui.Show("w400 h460")
}

ShowDecryptNearSelection(decryptedText) {
    try {
        MouseGetPos(&mouseX, &mouseY)
        ToolTip("解密: " . decryptedText, mouseX + 20, mouseY - 30)
        SetTimer(ClearToolTip, -3000)
    } catch {
        ToolTip("解密: " . decryptedText, 400, 300)
        SetTimer(ClearToolTip, -3000)
    }
}

; ===============================================
; 设置界面（支持：密钥、加密输出模式、默认解码模式）
; ===============================================
^!s::ShowSettings()

ShowSettings() {
    global SettingsGui
    try {
        SettingsGui.Show()
        return
    }
    catch {
        ; 忽略错误，创建新界面
    }
    SettingsGui := Gui("+Resize", "ChatCipher 设置")
    SettingsGui.Add("Text", "x10 y10", "密钥设置:")
    keyEdit := SettingsGui.Add("Edit", "x10 y30 w360 +Password", CipherKey)
    SettingsGui.Add("Text", "x10 y70", "加密输出模式:")
    encodeDDL := SettingsGui.Add("DropDownList", "x10 y90 w200", ["UTF-8", "UTF-16LE", "GBK", "ANSI"])
    encodeDDL.Text := DefaultEncodeMode
    SettingsGui.Add("Text", "x220 y70", "默认解码模式:")
    decodeDDL := SettingsGui.Add("DropDownList", "x220 y90 w200", ["Auto", "UTF-8", "UTF-16LE", "GBK", "ANSI"])
    decodeDDL.Text := DefaultDecodeMode
    SettingsGui.Add("Text", "x10 y120", "输入方法:")
    inputDDL := SettingsGui.Add("DropDownList", "x10 y140 w200", ["Auto", "Manual"])
    inputDDL.Text := InputMethod
    SettingsGui.Add("Text", "x220 y120", "说明：Auto=自动输入，Manual=仅复制到剪贴板")
    saveBtn := SettingsGui.Add("Button", "x10 y180 w100", "保存设置")
    testBtn := SettingsGui.Add("Button", "x120 y180 w100", "测试加解密")
    saveBtn.OnEvent("Click", SaveSettings)
    testBtn.OnEvent("Click", TestEncDec)
    SaveSettings(*) {
        global CipherKey, DefaultEncodeMode, DefaultDecodeMode, InputMethod
        CipherKey := keyEdit.Text
        DefaultEncodeMode := encodeDDL.Text
        DefaultDecodeMode := decodeDDL.Text
        InputMethod := inputDDL.Text
        SaveConfig()
        ToolTip("设置已保存", 200, 200)
        SetTimer(ClearToolTip, -2000)
    }
    TestEncDec(*) {
        testText := InputBox("输入一段测试文本进行加解密", "测试文本").Value
        if (testText = "")
            return
        enc := XorCipher(testText, keyEdit.Text)
        dec := XorDecipherByMode(enc, keyEdit.Text, DefaultDecodeMode)
        MsgBox("原文: " . testText . "`n密文: " . enc . "`n解密: " . dec, "测试结果")
    }
    SettingsGui.Show("w420 h220")
}

; ===============================================
; 快捷键
; ===============================================
^!e::{
    Send("^c")
    Sleep(100)
    selectedText := A_Clipboard
    if (selectedText = "") {
        ToolTip("请先选中要加密的文本", 300, 100)
        SetTimer(ClearToolTip, -2000)
        return
    }
    
    ; 检查是否包含密文，如果包含则提示用户
    pureCipher := ExtractPureCipher(selectedText)
    if (pureCipher != selectedText) {
        ToolTip("检测到密文，请只选择要加密的纯文本", 300, 100)
        SetTimer(ClearToolTip, -2000)
        return
    }
    
    if (DefaultEncodeMode = "Unicode") {
        if (RegExMatch(selectedText, "^[0-9A-Fa-f]{8,}$") && Mod(StrLen(selectedText), 4) = 0) {
            ToolTip("选中文本疑似已是密文(Unicode)", 300, 100)
            SetTimer(ClearToolTip, -2000)
            return
        }
    } else {
        if (RegExMatch(selectedText, "^[0-9A-Fa-f]{4,}$") && Mod(StrLen(selectedText), 2) = 0) {
            ToolTip("选中文本疑似已是密文(UTF-8/字节)", 300, 100)
            SetTimer(ClearToolTip, -2000)
            return
        }
    }
    encrypted := XorCipher(selectedText, CipherKey)
    
    ; 根据用户设置的输入方法进行处理
    success := false
    
    if (InputMethod = "Manual") {
        ; 仅复制到剪贴板，不自动输入
        try {
            A_Clipboard := ""
            A_Clipboard := encrypted
            if (ClipWait(2)) {
                success := true
            } else {
                success := false
            }
        } catch {
            success := false
        }
    } else {
        ; Auto模式：自动尝试多种方法
        ; 方法1：使用剪贴板 + Ctrl+V
        try {
            backup := ClipboardAll()
            A_Clipboard := ""
            A_Clipboard := encrypted
            if (ClipWait(1)) {
                Send("^v")
                Sleep(100)
                success := true
            }
            A_Clipboard := backup
        } catch {
            ; 方法1失败，继续尝试其他方法
        }
        
        ; 方法2：如果方法1失败，尝试直接发送文本
        if (!success) {
            try {
                SendText(encrypted)
                success := true
            } catch {
                ; 方法2失败，尝试方法3
            }
        }
        
        ; 方法3：如果前两种方法都失败，尝试逐字符发送
        if (!success) {
            try {
                for i, char in StrSplit(encrypted) {
                    Send(char)
                    Sleep(10)
                }
                success := true
            } catch {
                ; 所有方法都失败
            }
        }
    }
    
    if (success) {
        if (InputMethod = "Manual") {
            ToolTip("已加密并复制到剪贴板: " . encrypted, 300, 100)
        } else {
            ToolTip("已加密: " . encrypted, 300, 100)
        }
    } else {
        ToolTip("加密完成，但无法自动输入。请手动粘贴: " . encrypted, 300, 100)
    }
    SetTimer(ClearToolTip, -3000)
}

^!d::{
    Send("^c")
    Sleep(100)
    selectedText := A_Clipboard
    if (selectedText = "") {
        ToolTip("请先选中要解密的密文", 300, 100)
        SetTimer(ClearToolTip, -2000)
        return
    }
    
    ; 从混合文本中提取纯密文
    pureCipher := ExtractPureCipher(selectedText)
    
    ; 如果提取到多个密文行，分别解密每行
    if (InStr(pureCipher, "`n")) {
        cipherLines := StrSplit(pureCipher, "`n")
        decryptedLines := []
        
        for cipherLine in cipherLines {
            if (cipherLine != "") {
                mode := DefaultDecodeMode
                decrypted := XorDecipherByMode(cipherLine, CipherKey, mode)
                if (decrypted != cipherLine && decrypted != "") {
                    decryptedLines.Push(decrypted)
                } else {
                    decryptedLines.Push(cipherLine)  ; 解密失败，保留原密文
                }
            }
        }
        
        ; 显示所有解密结果
        finalResult := ""
        for i, decrypted in decryptedLines {
            if (i > 1)
                finalResult .= "`n"
            finalResult .= decrypted
        }
        ShowDecryptNearSelection(finalResult)
    } else {
        ; 单行密文，按原逻辑处理
        mode := DefaultDecodeMode
        decrypted := XorDecipherByMode(pureCipher, CipherKey, mode)
        if (decrypted != pureCipher && decrypted != "")
            ShowDecryptNearSelection(decrypted)
        else
            ShowEncodingSelection(pureCipher, CipherKey)
    }
}

; ===============================================
; 配置读写
; ===============================================
LoadConfig() {
    global CipherKey, DefaultEncodeMode, DefaultDecodeMode, ShowTooltipOnStart, InputMethod, ConfigFile
    try {
        if FileExist(ConfigFile) {
            CipherKey := IniRead(ConfigFile, "ChatCipher", "CipherKey", CipherKey)
            DefaultEncodeMode := IniRead(ConfigFile, "ChatCipher", "DefaultEncodeMode", DefaultEncodeMode)
            DefaultDecodeMode := IniRead(ConfigFile, "ChatCipher", "DefaultDecodeMode", DefaultDecodeMode)
            ShowTooltipOnStart := IniRead(ConfigFile, "ChatCipher", "ShowTooltipOnStart", ShowTooltipOnStart)
            InputMethod := IniRead(ConfigFile, "ChatCipher", "InputMethod", InputMethod)
        }
    }
    catch {
        ; 忽略读取错误
    }
}

SaveConfig() {
    global CipherKey, DefaultEncodeMode, DefaultDecodeMode, ShowTooltipOnStart, InputMethod, ConfigFile
    try {
        IniWrite(CipherKey, ConfigFile, "ChatCipher", "CipherKey")
        IniWrite(DefaultEncodeMode, ConfigFile, "ChatCipher", "DefaultEncodeMode")
        IniWrite(DefaultDecodeMode, ConfigFile, "ChatCipher", "DefaultDecodeMode")
        IniWrite(ShowTooltipOnStart, ConfigFile, "ChatCipher", "ShowTooltipOnStart")
        IniWrite(InputMethod, ConfigFile, "ChatCipher", "InputMethod")
    }
    catch {
        ; 忽略写入错误
    }
}

; ===============================================
; 通用
; ===============================================
ClearToolTip() {
    ToolTip()
}

OnExit(ExitFunc)
ExitFunc(ExitReason, ExitCode) {
    ClearToolTip()
}

if (ShowTooltipOnStart) {
    tip := "ChatCipher 已启动`nCtrl+Alt+S 打开设置`n选中文本 Ctrl+Alt+E 加密，Ctrl+Alt+D 解密"
    if (CipherKey = "CHANGE_ME")
        tip .= "`n`n提示：请先设置你的密钥（当前仍是占位符 CHANGE_ME）"
    ToolTip(tip, 600, 100)
    SetTimer(ClearToolTip, -5000)
}


; 清洗十六进制字符串：
; - 保留 [0-9A-Fa-f]
; - 根据 unitLen(2/4) 裁剪末尾不完整单元
SanitizeHex(hexText, unitLen := 2) {
    if (unitLen != 2 && unitLen != 4)
        unitLen := 2
    cleaned := RegExReplace(hexText, "[^0-9A-Fa-f]", "")
    rem := Mod(StrLen(cleaned), unitLen)
    if (rem != 0)
        cleaned := SubStr(cleaned, 1, StrLen(cleaned) - rem)
    return cleaned
}

; 从混合文本中提取纯密文部分
ExtractPureCipher(text) {
    ; 按行分割文本
    lines := StrSplit(text, "`n")
    cipherLines := []
    
    for line in lines {
        ; 去除行首的时间戳和用户名（格式：用户名: MM-DD HH:MM:SS）
        cleanLine := RegExReplace(line, "^[^:]+:\s*\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s*", "")
        
        ; 检查是否只包含十六进制字符
        if (RegExMatch(cleanLine, "^[0-9A-Fa-f\s]+$")) {
            ; 去除空格并检查长度
            hexOnly := RegExReplace(cleanLine, "\s", "")
            if (StrLen(hexOnly) >= 4 && Mod(StrLen(hexOnly), 2) = 0) {
                cipherLines.Push(hexOnly)
            }
        }
    }
    
    ; 如果找到密文行，返回所有密文连接；否则返回原文本
    if (cipherLines.Length > 0) {
        result := ""
        for i, cipher in cipherLines {
            if (i > 1)
                result .= "`n"  ; 用换行符连接多个密文
            result .= cipher
        }
        return result
    }
    return text
}

