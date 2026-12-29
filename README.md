# DNSAnalyzer

ابزار آزمایش و تحلیل سرورهای DNS برای اندروید.

## امکانات نسخه 1.0

- آزمایش DNS با UDP
- آزمایش DNS با TCP
- اندازه گیری زمان پاسخ
- بررسی پاسخ معتبر DNS
- افزودن DNS دلخواه
- پشتیبانی از Android 10 و بالاتر
- ساخت خودکار APK با GitHub Actions

## فناوری

- Java
- Android SDK
- Gradle
- GitHub Actions

## ساخت APK

به قسمت Actions در GitHub بروید.

Workflow با نام DNSAnalyzer Android Build را انتخاب کنید.

روی Run workflow بزنید.

پس از اتمام موفق Build، فایل APK را از قسمت Artifacts دریافت کنید.

## نکته

نتایج آزمایش به شبکه فعلی دستگاه وابسته هستند.
عدم پاسخ DNS لزوماً به معنی خراب بودن سرور نیست.
