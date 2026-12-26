# The code is only trimmed. It is not renamed or rewritten, so error reports stay readable.
-dontobfuscate
-dontoptimize
-keepattributes *Annotation*,Signature,SourceFile,LineNumberTable
-keepclassmembers class * { @android.webkit.JavascriptInterface <methods>; }
-dontwarn org.jetbrains.annotations.**
