import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
import 'package:shared_preferences/shared_preferences.dart';

// بعد نشر خادم Cloudflare، استبدل هذا العنوان بعنوان Worker الحقيقي.
// مثال: https://kh-linkguard-api.your-subdomain.workers.dev
const String backendBaseUrl = 'https://YOUR-WORKER-NAME.workers.dev';

const Color _background = Color(0xFF090711);
const Color _surface = Color(0xFF171325);
const Color _surface2 = Color(0xFF211A35);
const Color _purple = Color(0xFF8B5CF6);
const Color _purpleLight = Color(0xFFBDA4FF);
const Color _white = Color(0xFFF6F3FF);
const Color _muted = Color(0xFFA9A2B8);
const Color _red = Color(0xFFFF5D73);
const Color _orange = Color(0xFFFFB454);
const Color _green = Color(0xFF54D6A0);

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const LinkGuardApp());
}

class LinkGuardApp extends StatelessWidget {
  const LinkGuardApp({super.key});

  @override
  Widget build(BuildContext context) {
    final colorScheme = ColorScheme.fromSeed(
      seedColor: _purple,
      brightness: Brightness.dark,
      surface: _surface,
    );

    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'KH LinkGuard',
      theme: ThemeData(
        useMaterial3: true,
        colorScheme: colorScheme,
        scaffoldBackgroundColor: _background,
        fontFamily: null,
        appBarTheme: const AppBarTheme(
          backgroundColor: _background,
          foregroundColor: _white,
          centerTitle: false,
          elevation: 0,
        ),
        inputDecorationTheme: InputDecorationTheme(
          filled: true,
          fillColor: _surface2,
          hintStyle: const TextStyle(color: _muted),
          border: OutlineInputBorder(
            borderRadius: BorderRadius.circular(18),
            borderSide: BorderSide.none,
          ),
          enabledBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(18),
            borderSide: const BorderSide(color: Color(0xFF342A4B)),
          ),
          focusedBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(18),
            borderSide: const BorderSide(color: _purple, width: 1.5),
          ),
        ),
      ),
      home: const MainShell(),
    );
  }
}

class ScanRecord {
  const ScanRecord({
    required this.url,
    required this.analysisId,
    required this.status,
    required this.createdAt,
    this.malicious = 0,
    this.suspicious = 0,
    this.harmless = 0,
    this.undetected = 0,
    this.timeout = 0,
    this.detections = const [],
  });

  final String url;
  final String analysisId;
  final String status;
  final DateTime createdAt;
  final int malicious;
  final int suspicious;
  final int harmless;
  final int undetected;
  final int timeout;
  final List<String> detections;

  int get totalDetections => malicious + suspicious;

  ScanRecord copyWith({
    String? status,
    int? malicious,
    int? suspicious,
    int? harmless,
    int? undetected,
    int? timeout,
    List<String>? detections,
  }) {
    return ScanRecord(
      url: url,
      analysisId: analysisId,
      status: status ?? this.status,
      createdAt: createdAt,
      malicious: malicious ?? this.malicious,
      suspicious: suspicious ?? this.suspicious,
      harmless: harmless ?? this.harmless,
      undetected: undetected ?? this.undetected,
      timeout: timeout ?? this.timeout,
      detections: detections ?? this.detections,
    );
  }

  Map<String, dynamic> toJson() => {
        'url': url,
        'analysisId': analysisId,
        'status': status,
        'createdAt': createdAt.toIso8601String(),
        'malicious': malicious,
        'suspicious': suspicious,
        'harmless': harmless,
        'undetected': undetected,
        'timeout': timeout,
        'detections': detections,
      };

  factory ScanRecord.fromJson(Map<String, dynamic> json) {
    int readInt(String key) => (json[key] as num?)?.toInt() ?? 0;
    final rawDetections = json['detections'];
    return ScanRecord(
      url: json['url']?.toString() ?? '',
      analysisId: json['analysisId']?.toString() ?? '',
      status: json['status']?.toString() ?? 'queued',
      createdAt: DateTime.tryParse(json['createdAt']?.toString() ?? '') ?? DateTime.now(),
      malicious: readInt('malicious'),
      suspicious: readInt('suspicious'),
      harmless: readInt('harmless'),
      undetected: readInt('undetected'),
      timeout: readInt('timeout'),
      detections: rawDetections is List
          ? rawDetections.map((item) => item.toString()).toList()
          : const [],
    );
  }
}

class LinkGuardApiException implements Exception {
  const LinkGuardApiException(this.message, {this.statusCode});

  final String message;
  final int? statusCode;

  @override
  String toString() => message;
}

class LinkGuardApi {
  static String get _baseUrl => backendBaseUrl.replaceFirst(RegExp(r'/+$'), '');

  static bool get isConfigured =>
      !backendBaseUrl.contains('YOUR-WORKER-NAME') &&
      backendBaseUrl.startsWith('https://');

  static Future<Map<String, dynamic>> _readResponse(http.Response response) async {
    Map<String, dynamic> data;
    try {
      final decoded = jsonDecode(response.body);
      data = decoded is Map<String, dynamic> ? decoded : <String, dynamic>{};
    } catch (_) {
      data = <String, dynamic>{};
    }

    if (response.statusCode < 200 || response.statusCode >= 300 || data['ok'] != true) {
      final message = data['error']?.toString() ??
          'حدث خطأ في الاتصال بالخادم (رمز ${response.statusCode}).';
      throw LinkGuardApiException(message, statusCode: response.statusCode);
    }
    return data;
  }

  static Future<String> startScan(String url) async {
    final response = await http
        .post(
          Uri.parse('$_baseUrl/api/scan'),
          headers: const {'Content-Type': 'application/json'},
          body: jsonEncode({'url': url}),
        )
        .timeout(const Duration(seconds: 30));

    final data = await _readResponse(response);
    final id = data['analysisId']?.toString() ?? '';
    if (id.isEmpty) {
      throw const LinkGuardApiException('لم يصل معرّف التحليل من الخادم.');
    }
    return id;
  }

  static Future<Map<String, dynamic>> getAnalysis(String analysisId) async {
    final uri = Uri.parse('$_baseUrl/api/analysis').replace(
      queryParameters: {'analysisId': analysisId},
    );
    final response = await http.get(uri).timeout(const Duration(seconds: 25));
    return _readResponse(response);
  }
}

class MainShell extends StatefulWidget {
  const MainShell({super.key});

  @override
  State<MainShell> createState() => _MainShellState();
}

class _MainShellState extends State<MainShell> {
  static const String _historyKey = 'kh_linkguard_history_v1';
  final SharedPreferencesAsync _preferences = SharedPreferencesAsync();

  int _selectedIndex = 0;
  List<ScanRecord> _history = [];
  bool _historyLoaded = false;

  @override
  void initState() {
    super.initState();
    _loadHistory();
  }

  Future<void> _loadHistory() async {
    try {
      final saved = await _preferences.getStringList(_historyKey) ?? <String>[];
      final loaded = <ScanRecord>[];
      for (final item in saved) {
        try {
          final decoded = jsonDecode(item);
          if (decoded is Map<String, dynamic>) {
            loaded.add(ScanRecord.fromJson(decoded));
          }
        } catch (_) {
          // تجاهل السجل التالف بدلاً من تعطيل التطبيق.
        }
      }
      if (!mounted) return;
      setState(() {
        _history = loaded;
        _historyLoaded = true;
      });
    } catch (_) {
      if (!mounted) return;
      setState(() => _historyLoaded = true);
    }
  }

  Future<void> _saveRecord(ScanRecord record) async {
    final updated = [
      record,
      ..._history.where((item) => item.analysisId != record.analysisId),
    ].take(30).toList();

    if (mounted) setState(() => _history = updated);

    try {
      await _preferences.setStringList(
        _historyKey,
        updated.map((item) => jsonEncode(item.toJson())).toList(),
      );
    } catch (_) {
      // يبقى الفحص ظاهراً في الجلسة الحالية حتى لو تعذر حفظ السجل.
    }
  }

  Future<void> _clearHistory() async {
    setState(() => _history = []);
    await _preferences.remove(_historyKey);
  }

  @override
  Widget build(BuildContext context) {
    final pages = [
      HomeScreen(onSaveRecord: _saveRecord),
      HistoryScreen(records: _history, loaded: _historyLoaded, onClear: _clearHistory),
      const DeveloperScreen(),
      const SettingsScreen(),
    ];

    return Directionality(
      textDirection: TextDirection.rtl,
      child: Scaffold(
        appBar: AppBar(
          title: Row(
            children: [
              Container(
                width: 36,
                height: 36,
                decoration: BoxDecoration(
                  borderRadius: BorderRadius.circular(11),
                  gradient: const LinearGradient(
                    colors: [_purple, Color(0xFF4C1D95)],
                    begin: Alignment.topLeft,
                    end: Alignment.bottomRight,
                  ),
                ),
                child: const Icon(Icons.shield_outlined, color: Colors.white, size: 22),
              ),
              const SizedBox(width: 10),
              const Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text('KH LinkGuard', style: TextStyle(fontSize: 17, fontWeight: FontWeight.w800)),
                  Text('فاحص الروابط', style: TextStyle(fontSize: 11, color: _muted)),
                ],
              ),
            ],
          ),
        ),
        body: IndexedStack(index: _selectedIndex, children: pages),
        bottomNavigationBar: NavigationBar(
          selectedIndex: _selectedIndex,
          onDestinationSelected: (index) => setState(() => _selectedIndex = index),
          backgroundColor: _surface,
          indicatorColor: _purple.withValues(alpha: 0.22),
          destinations: const [
            NavigationDestination(icon: Icon(Icons.radar_outlined), selectedIcon: Icon(Icons.radar), label: 'الفحص'),
            NavigationDestination(icon: Icon(Icons.history), label: 'السجل'),
            NavigationDestination(icon: Icon(Icons.person_outline), label: 'المطوّر'),
            NavigationDestination(icon: Icon(Icons.settings_outlined), label: 'الإعدادات'),
          ],
        ),
      ),
    );
  }
}

class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key, required this.onSaveRecord});

  final Future<void> Function(ScanRecord record) onSaveRecord;

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  final TextEditingController _urlController = TextEditingController();
  bool _busy = false;
  String _progressText = 'افحص الرابط قبل فتحه';
  ScanRecord? _latestRecord;

  @override
  void dispose() {
    _urlController.dispose();
    super.dispose();
  }

  String? _normalizeUrl(String input) {
    var value = input.trim();
    if (value.isEmpty) return null;
    if (!value.contains('://')) value = 'https://$value';

    final uri = Uri.tryParse(value);
    if (uri == null || !uri.isAbsolute || uri.host.isEmpty) return null;
    if (uri.scheme != 'http' && uri.scheme != 'https') return null;
    if (uri.userInfo.isNotEmpty) return null;
    return uri.toString();
  }

  Future<void> _scan() async {
    if (_busy) return;

    if (!LinkGuardApi.isConfigured) {
      _showMessage('أكمل إعداد رابط خادم Cloudflare داخل ملف main.dart أولاً.');
      return;
    }

    final normalized = _normalizeUrl(_urlController.text);
    if (normalized == null) {
      _showMessage('اكتب رابطاً صحيحاً، مثل https://example.com');
      return;
    }

    setState(() {
      _busy = true;
      _progressText = 'يتم إرسال الرابط إلى خدمة الفحص...';
    });

    try {
      final analysisId = await LinkGuardApi.startScan(normalized);
      var record = ScanRecord(
        url: normalized,
        analysisId: analysisId,
        status: 'queued',
        createdAt: DateTime.now(),
      );
      _latestRecord = record;
      await widget.onSaveRecord(record);
      if (mounted) setState(() => _progressText = 'تم إرسال الرابط. ننتظر نتيجة التحليل...');

      // VirusTotal's default public API quota is limited. The app makes no more
      // than three automatic status requests after the initial submission.
      for (var attempt = 0; attempt < 3; attempt++) {
        await Future<void>.delayed(const Duration(seconds: 12));
        if (!mounted) return;
        setState(() => _progressText = 'جارٍ انتظار نتيجة VirusTotal (${attempt + 1}/3)...');

        final data = await LinkGuardApi.getAnalysis(analysisId);
        record = _recordFromAnalysis(record, data);
        _latestRecord = record;
        await widget.onSaveRecord(record);
        if (!mounted) return;
        setState(() {});

        if (record.status == 'completed') {
          _progressText = 'اكتمل التحليل.';
          break;
        }
      }

      if (mounted && record.status != 'completed') {
        setState(() => _progressText = 'التحليل ما زال جارياً. استخدم زر تحديث النتيجة لاحقاً.');
      }
    } on LinkGuardApiException catch (error) {
      if (mounted) {
        setState(() => _progressText = error.message);
        _showMessage(error.message);
      }
    } on TimeoutException {
      if (mounted) {
        setState(() => _progressText = 'انتهت مهلة الاتصال. تحقق من الإنترنت ثم حاول تحديث النتيجة.');
        _showMessage('انتهت مهلة الاتصال بالخادم.');
      }
    } catch (error) {
      if (mounted) {
        setState(() => _progressText = 'حدث خطأ غير متوقع أثناء الفحص.');
        _showMessage('تعذر إكمال الفحص. تحقق من إعداد الخادم والإنترنت.');
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  ScanRecord _recordFromAnalysis(ScanRecord oldRecord, Map<String, dynamic> data) {
    final rawStats = data['stats'];
    final stats = rawStats is Map<String, dynamic> ? rawStats : <String, dynamic>{};
    final rawDetections = data['detections'];
    final detections = <String>[];
    if (rawDetections is List) {
      for (final item in rawDetections) {
        if (item is Map) {
          final engine = item['engine']?.toString() ?? 'محرك غير معروف';
          final category = item['category']?.toString() ?? '';
          final result = item['result']?.toString() ?? '';
          detections.add('$engine — ${category == 'malicious' ? 'ضار' : 'مشبوه'}${result.isNotEmpty ? ': $result' : ''}');
        }
      }
    }

    int count(String key) => (stats[key] as num?)?.toInt() ?? 0;
    return oldRecord.copyWith(
      status: data['status']?.toString() ?? 'queued',
      malicious: count('malicious'),
      suspicious: count('suspicious'),
      harmless: count('harmless'),
      undetected: count('undetected'),
      timeout: count('timeout'),
      detections: detections,
    );
  }

  Future<void> _refreshLatest() async {
    final record = _latestRecord;
    if (record == null || record.analysisId.isEmpty || _busy) return;
    setState(() {
      _busy = true;
      _progressText = 'جارٍ تحديث نتيجة التحليل...';
    });
    try {
      final data = await LinkGuardApi.getAnalysis(record.analysisId);
      final updated = _recordFromAnalysis(record, data);
      _latestRecord = updated;
      await widget.onSaveRecord(updated);
      if (mounted) {
        setState(() => _progressText = updated.status == 'completed'
            ? 'اكتمل التحليل.'
            : 'التحليل لم يكتمل بعد. أعد المحاولة لاحقاً.');
      }
    } on LinkGuardApiException catch (error) {
      if (mounted) setState(() => _progressText = error.message);
      _showMessage(error.message);
    } catch (_) {
      _showMessage('تعذر تحديث النتيجة. تحقق من الإنترنت.');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  void _showMessage(String message) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(message), behavior: SnackBarBehavior.floating),
    );
  }

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.fromLTRB(18, 10, 18, 24),
      children: [
        Container(
          padding: const EdgeInsets.all(20),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(24),
            gradient: const LinearGradient(
              colors: [Color(0xFF24163F), Color(0xFF120E20)],
              begin: Alignment.topRight,
              end: Alignment.bottomLeft,
            ),
            border: Border.all(color: _purple.withValues(alpha: 0.35)),
          ),
          child: const Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Icon(Icons.shield_moon_outlined, color: _purpleLight, size: 34),
              SizedBox(height: 14),
              Text('افحص قبل أن تضغط', style: TextStyle(color: _white, fontSize: 23, fontWeight: FontWeight.w900)),
              SizedBox(height: 7),
              Text(
                'أرسل الرابط إلى VirusTotal لتحليله ومقارنة نتائجه مع محركات الفحص المتاحة.',
                style: TextStyle(color: _muted, height: 1.55, fontSize: 13),
              ),
            ],
          ),
        ),
        const SizedBox(height: 22),
        const Text('الرابط المراد فحصه', style: TextStyle(color: _white, fontWeight: FontWeight.w700)),
        const SizedBox(height: 10),
        TextField(
          controller: _urlController,
          textDirection: TextDirection.ltr,
          textAlign: TextAlign.left,
          keyboardType: TextInputType.url,
          autocorrect: false,
          enableSuggestions: false,
          decoration: const InputDecoration(
            hintText: 'https://example.com',
            prefixIcon: Icon(Icons.link, color: _purpleLight),
          ),
          onSubmitted: (_) => _scan(),
        ),
        const SizedBox(height: 13),
        SizedBox(
          height: 54,
          child: FilledButton.icon(
            onPressed: _busy ? null : _scan,
            icon: _busy
                ? const SizedBox(width: 19, height: 19, child: CircularProgressIndicator(strokeWidth: 2))
                : const Icon(Icons.search),
            label: Text(_busy ? 'جارٍ الفحص...' : 'افحص الرابط الآن', style: const TextStyle(fontWeight: FontWeight.w800)),
            style: FilledButton.styleFrom(
              backgroundColor: _purple,
              foregroundColor: Colors.white,
              disabledBackgroundColor: _purple.withValues(alpha: 0.45),
              shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
            ),
          ),
        ),
        const SizedBox(height: 12),
        Text(_progressText, style: const TextStyle(color: _muted, fontSize: 12, height: 1.5)),
        if (_latestRecord != null) ...[
          const SizedBox(height: 20),
          _ResultCard(record: _latestRecord!, onRefresh: _refreshLatest, busy: _busy),
        ],
        const SizedBox(height: 22),
        const _PrivacyNotice(),
      ],
    );
  }
}

class _ResultCard extends StatelessWidget {
  const _ResultCard({required this.record, required this.onRefresh, required this.busy});

  final ScanRecord record;
  final VoidCallback onRefresh;
  final bool busy;

  @override
  Widget build(BuildContext context) {
    final completed = record.status == 'completed';
    final hasDetections = record.totalDetections > 0;
    final statusColor = !completed ? _orange : (hasDetections ? _red : _green);

    return Container(
      padding: const EdgeInsets.all(17),
      decoration: BoxDecoration(
        color: _surface,
        borderRadius: BorderRadius.circular(22),
        border: Border.all(color: statusColor.withValues(alpha: 0.42)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(completed ? (hasDetections ? Icons.warning_amber_rounded : Icons.verified_user_outlined) : Icons.hourglass_top_rounded, color: statusColor),
              const SizedBox(width: 9),
              Expanded(child: Text(completed ? (hasDetections ? 'تم رصد مؤشرات خطر' : 'لم تُسجّل محركات الفحص مؤشرات ضارة') : 'التحليل قيد الانتظار', style: const TextStyle(color: _white, fontWeight: FontWeight.w800))),
            ],
          ),
          const SizedBox(height: 12),
          SelectableText(record.url, textDirection: TextDirection.ltr, style: const TextStyle(color: _muted, fontSize: 12)),
          const SizedBox(height: 15),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              _StatChip(label: 'ضار', value: record.malicious, color: _red),
              _StatChip(label: 'مشبوه', value: record.suspicious, color: _orange),
              _StatChip(label: 'سليم', value: record.harmless, color: _green),
              _StatChip(label: 'غير محسوم', value: record.undetected, color: _muted),
            ],
          ),
          if (record.detections.isNotEmpty) ...[
            const SizedBox(height: 14),
            const Text('المحركات التي أبلغت عن خطر', style: TextStyle(color: _white, fontWeight: FontWeight.w700, fontSize: 13)),
            const SizedBox(height: 7),
            ...record.detections.take(8).map((item) => Padding(
                  padding: const EdgeInsets.only(bottom: 5),
                  child: Text('• $item', style: const TextStyle(color: _muted, fontSize: 12, height: 1.4)),
                )),
          ],
          const SizedBox(height: 14),
          OutlinedButton.icon(
            onPressed: busy ? null : onRefresh,
            icon: const Icon(Icons.refresh, size: 18),
            label: const Text('تحديث النتيجة'),
            style: OutlinedButton.styleFrom(foregroundColor: _purpleLight, side: const BorderSide(color: Color(0xFF51416F))),
          ),
          const SizedBox(height: 7),
          const Text('نتيجة VirusTotal لا تعني ضمان سلامة الرابط بنسبة 100%.', style: TextStyle(color: _muted, fontSize: 10)),
        ],
      ),
    );
  }
}

class _StatChip extends StatelessWidget {
  const _StatChip({required this.label, required this.value, required this.color});
  final String label;
  final int value;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 8),
      decoration: BoxDecoration(color: color.withValues(alpha: 0.10), borderRadius: BorderRadius.circular(12), border: Border.all(color: color.withValues(alpha: 0.28))),
      child: Text('$label: $value', style: TextStyle(color: color, fontSize: 12, fontWeight: FontWeight.w700)),
    );
  }
}

class _PrivacyNotice extends StatelessWidget {
  const _PrivacyNotice();

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(color: const Color(0xFF201B2B), borderRadius: BorderRadius.circular(16)),
      child: const Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.privacy_tip_outlined, color: _orange, size: 20),
          SizedBox(width: 10),
          Expanded(child: Text('تنبيه الخصوصية: لا تفحص روابط خاصة أو سرية أو تحتوي رموز دخول؛ قد تُضاف المؤشرات المرسلة إلى مجموعة بيانات VirusTotal وتصبح متاحة لمجتمعها.', style: TextStyle(color: _muted, fontSize: 11, height: 1.55))),
        ],
      ),
    );
  }
}

class HistoryScreen extends StatelessWidget {
  const HistoryScreen({super.key, required this.records, required this.loaded, required this.onClear});

  final List<ScanRecord> records;
  final bool loaded;
  final Future<void> Function() onClear;

  @override
  Widget build(BuildContext context) {
    if (!loaded) return const Center(child: CircularProgressIndicator());
    return ListView(
      padding: const EdgeInsets.all(18),
      children: [
        Row(
          children: [
            const Expanded(child: Text('سجل الفحوصات', style: TextStyle(color: _white, fontSize: 20, fontWeight: FontWeight.w800))),
            if (records.isNotEmpty)
              TextButton.icon(
                onPressed: () async {
                  final confirmed = await showDialog<bool>(
                    context: context,
                    builder: (context) => AlertDialog(
                      title: const Text('مسح السجل؟'),
                      content: const Text('سيتم حذف سجلات الفحص المحفوظة على هذا الجهاز.'),
                      actions: [
                        TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('إلغاء')),
                        FilledButton(onPressed: () => Navigator.pop(context, true), child: const Text('مسح')),
                      ],
                    ),
                  );
                  if (confirmed == true) await onClear();
                },
                icon: const Icon(Icons.delete_outline, size: 18),
                label: const Text('مسح'),
              ),
          ],
        ),
        const SizedBox(height: 12),
        if (records.isEmpty)
          const Padding(
            padding: EdgeInsets.only(top: 70),
            child: Column(
              children: [Icon(Icons.history, color: _muted, size: 48), SizedBox(height: 12), Text('لا توجد فحوصات محفوظة حتى الآن', style: TextStyle(color: _muted))],
            ),
          )
        else
          ...records.map((record) => Padding(
                padding: const EdgeInsets.only(bottom: 10),
                child: Container(
                  padding: const EdgeInsets.all(14),
                  decoration: BoxDecoration(color: _surface, borderRadius: BorderRadius.circular(16), border: Border.all(color: const Color(0xFF302743))),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(record.url, maxLines: 2, overflow: TextOverflow.ellipsis, textDirection: TextDirection.ltr, style: const TextStyle(color: _white, fontSize: 12)),
                      const SizedBox(height: 8),
                      Row(
                        children: [
                          Text(record.status == 'completed' ? 'مكتمل' : 'قيد التحليل', style: TextStyle(color: record.status == 'completed' ? _green : _orange, fontSize: 11)),
                          const Spacer(),
                          Text('ضار: ${record.malicious}  |  مشبوه: ${record.suspicious}', style: const TextStyle(color: _muted, fontSize: 11)),
                        ],
                      ),
                      const SizedBox(height: 4),
                      Text('${record.createdAt.year}/${record.createdAt.month.toString().padLeft(2, '0')}/${record.createdAt.day.toString().padLeft(2, '0')}', style: const TextStyle(color: _muted, fontSize: 10)),
                    ],
                  ),
                ),
              )),
      ],
    );
  }
}

class DeveloperScreen extends StatelessWidget {
  const DeveloperScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        const SizedBox(height: 15),
        Center(
          child: Container(
            width: 104,
            height: 104,
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(30),
              gradient: const LinearGradient(colors: [_purple, Color(0xFF35146B)], begin: Alignment.topLeft, end: Alignment.bottomRight),
              boxShadow: [BoxShadow(color: _purple.withValues(alpha: 0.25), blurRadius: 25, spreadRadius: 2)],
            ),
            child: const Icon(Icons.shield_outlined, size: 58, color: Colors.white),
          ),
        ),
        const SizedBox(height: 20),
        const Center(child: Text('KH LinkGuard', style: TextStyle(color: _white, fontSize: 22, fontWeight: FontWeight.w900))),
        const SizedBox(height: 7),
        const Center(child: Text('فاحص الروابط', style: TextStyle(color: _purpleLight, fontSize: 15))),
        const SizedBox(height: 26),
        _InfoTile(icon: Icons.person_outline, title: 'المطوّر', value: 'خالد نور الدين الشامي'),
        _InfoTile(icon: Icons.security_outlined, title: 'مصدر التحليل', value: 'VirusTotal API v3'),
        _InfoTile(icon: Icons.phone_android_outlined, title: 'نوع التطبيق', value: 'Android / Flutter'),
        const SizedBox(height: 12),
        const Text('يساعد التطبيق على فحص الروابط وإظهار نتائج محركات التحليل. لا يمثل التطبيق ضماناً مطلقاً ضد التصيد أو البرمجيات الضارة.', style: TextStyle(color: _muted, height: 1.6, fontSize: 12)),
      ],
    );
  }
}

class SettingsScreen extends StatelessWidget {
  const SettingsScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final configured = LinkGuardApi.isConfigured;
    return ListView(
      padding: const EdgeInsets.all(18),
      children: [
        const Text('الإعدادات والمعلومات', style: TextStyle(color: _white, fontSize: 20, fontWeight: FontWeight.w800)),
        const SizedBox(height: 16),
        _InfoTile(icon: Icons.cloud_outlined, title: 'اتصال الخادم', value: configured ? 'تم إدخال عنوان الخادم' : 'لم يتم إعداد عنوان الخادم'),
        _InfoTile(icon: Icons.key_outlined, title: 'مفتاح VirusTotal', value: 'محفوظ في الخادم فقط، وليس داخل التطبيق'),
        _InfoTile(icon: Icons.history, title: 'السجل', value: 'يحفظ آخر 30 فحصاً على هذا الجهاز'),
        const SizedBox(height: 12),
        const _PrivacyNotice(),
      ],
    );
  }
}

class _InfoTile extends StatelessWidget {
  const _InfoTile({required this.icon, required this.title, required this.value});
  final IconData icon;
  final String title;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Container(
      margin: const EdgeInsets.only(bottom: 10),
      padding: const EdgeInsets.all(15),
      decoration: BoxDecoration(color: _surface, borderRadius: BorderRadius.circular(16), border: Border.all(color: const Color(0xFF302743))),
      child: Row(
        children: [
          Icon(icon, color: _purpleLight),
          const SizedBox(width: 13),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(title, style: const TextStyle(color: _white, fontWeight: FontWeight.w700, fontSize: 13)),
                const SizedBox(height: 4),
                Text(value, style: const TextStyle(color: _muted, fontSize: 11, height: 1.4)),
              ],
            ),
          ),
        ],
      ),
    );
  }
}