import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/l10n/app_localizations.dart';
import '../../core/theme/app_theme.dart';
import '../../services/providers.dart';

class OnboardingPage extends ConsumerStatefulWidget {
  const OnboardingPage({super.key});

  @override
  ConsumerState<OnboardingPage> createState() => _OnboardingPageState();
}

class _OnboardingPageState extends ConsumerState<OnboardingPage> {
  late final PageController _controller;
  late int _page;
  bool _accepted = false;
  bool _saving = false;

  @override
  void initState() {
    super.initState();
    _page = ref.read(settingsProvider).onboardingCompleted ? 3 : 0;
    _controller = PageController(initialPage: _page);
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  Future<void> _next() async {
    if (_page < 2) {
      await _controller.nextPage(duration: const Duration(milliseconds: 280), curve: Curves.easeOut);
    } else if (_page == 2) {
      await ref.read(settingsProvider.notifier).completeOnboarding();
      if (mounted) {
        await _controller.nextPage(duration: const Duration(milliseconds: 280), curve: Curves.easeOut);
      }
    }
  }

  Future<void> _acceptConsent() async {
    if (!_accepted || _saving) return;
    setState(() => _saving = true);
    final settings = ref.read(settingsProvider);
    try {
      await ref.read(platformServiceProvider).configureSafety(
            consentAccepted: true,
            concurrency: settings.scanConcurrency,
            timeoutMs: settings.scanTimeoutMs,
            languageCode: settings.localeCode,
          );
      await ref.read(settingsProvider.notifier).setConsent(true);
      ref
        ..invalidate(currentNetworkProvider)
        ..invalidate(dashboardDataProvider)
        ..invalidate(alertsProvider);
    } catch (_) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(context.tr('errorGeneric'))),
        );
      }
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: SafeArea(
        child: Column(
          children: <Widget>[
            Expanded(
              child: PageView(
                physics: const NeverScrollableScrollPhysics(),
                controller: _controller,
                onPageChanged: (int index) => setState(() => _page = index),
                children: <Widget>[
                  _IntroSlide(
                    icon: Icons.router_outlined,
                    title: context.tr('onboarding1Title'),
                    body: context.tr('onboarding1Body'),
                  ),
                  _IntroSlide(
                    icon: Icons.lock_person_outlined,
                    title: context.tr('onboarding2Title'),
                    body: context.tr('onboarding2Body'),
                  ),
                  _IntroSlide(
                    icon: Icons.verified_user_outlined,
                    title: context.tr('onboarding3Title'),
                    body: context.tr('onboarding3Body'),
                  ),
                  _ConsentSlide(
                    accepted: _accepted,
                    saving: _saving,
                    onChanged: (bool value) => setState(() => _accepted = value),
                    onAccept: _acceptConsent,
                  ),
                ],
              ),
            ),
            Padding(
              padding: const EdgeInsets.fromLTRB(24, 8, 24, 20),
              child: Row(
                children: <Widget>[
                  ...List<Widget>.generate(
                    4,
                    (int index) => AnimatedContainer(
                      duration: const Duration(milliseconds: 200),
                      width: index == _page ? 24 : 8,
                      height: 8,
                      margin: const EdgeInsetsDirectional.only(end: 6),
                      decoration: BoxDecoration(
                        color: index == _page ? AppTheme.seed : Theme.of(context).colorScheme.outlineVariant,
                        borderRadius: BorderRadius.circular(8),
                      ),
                    ),
                  ),
                  const Spacer(),
                  if (_page < 3)
                    FilledButton.icon(
                      onPressed: _next,
                      icon: const Icon(Icons.arrow_forward_rounded),
                      label: Text(context.tr(_page == 2 ? 'done' : 'next')),
                    ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _IntroSlide extends StatelessWidget {
  const _IntroSlide({required this.icon, required this.title, required this.body});
  final IconData icon;
  final String title;
  final String body;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.all(30),
      child: Column(
        mainAxisAlignment: MainAxisAlignment.center,
        children: <Widget>[
          Container(
            width: 144,
            height: 144,
            decoration: BoxDecoration(
              gradient: LinearGradient(
                colors: <Color>[
                  Theme.of(context).colorScheme.primary,
                  Theme.of(context).colorScheme.tertiary,
                ],
                begin: Alignment.topLeft,
                end: Alignment.bottomRight,
              ),
              borderRadius: BorderRadius.circular(42),
            ),
            child: Icon(icon, color: Colors.white, size: 72),
          ),
          const SizedBox(height: 36),
          Text(context.tr('appName'), style: Theme.of(context).textTheme.titleMedium?.copyWith(color: Theme.of(context).colorScheme.primary)),
          const SizedBox(height: 12),
          Text(
            title,
            textAlign: TextAlign.center,
            style: Theme.of(context).textTheme.headlineSmall?.copyWith(fontWeight: FontWeight.w800, height: 1.3),
          ),
          const SizedBox(height: 18),
          Text(
            body,
            textAlign: TextAlign.center,
            style: Theme.of(context).textTheme.bodyLarge?.copyWith(height: 1.65, color: Theme.of(context).colorScheme.onSurfaceVariant),
          ),
        ],
      ),
    );
  }
}

class _ConsentSlide extends StatelessWidget {
  const _ConsentSlide({
    required this.accepted,
    required this.saving,
    required this.onChanged,
    required this.onAccept,
  });

  final bool accepted;
  final bool saving;
  final ValueChanged<bool> onChanged;
  final VoidCallback onAccept;

  @override
  Widget build(BuildContext context) {
    return SingleChildScrollView(
      padding: const EdgeInsets.all(26),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          const SizedBox(height: 28),
          Icon(Icons.gpp_maybe_outlined, size: 74, color: Theme.of(context).colorScheme.primary),
          const SizedBox(height: 22),
          Text(
            context.tr('consentTitle'),
            textAlign: TextAlign.center,
            style: Theme.of(context).textTheme.headlineSmall?.copyWith(fontWeight: FontWeight.w800),
          ),
          const SizedBox(height: 16),
          Text(context.tr('consentBody'), style: const TextStyle(height: 1.65, fontSize: 16)),
          const SizedBox(height: 20),
          InkWell(
            borderRadius: BorderRadius.circular(16),
            onTap: () => onChanged(!accepted),
            child: Container(
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                border: Border.all(color: accepted ? Theme.of(context).colorScheme.primary : Theme.of(context).colorScheme.outline),
                borderRadius: BorderRadius.circular(16),
              ),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Checkbox(value: accepted, onChanged: (bool? value) => onChanged(value ?? false)),
                  const SizedBox(width: 8),
                  Expanded(child: Text(context.tr('consentCheckbox'), style: const TextStyle(fontWeight: FontWeight.w700, height: 1.5))),
                ],
              ),
            ),
          ),
          const SizedBox(height: 14),
          Text(
            context.tr('consentLocked'),
            style: Theme.of(context).textTheme.bodySmall?.copyWith(color: Theme.of(context).colorScheme.onSurfaceVariant, height: 1.5),
          ),
          const SizedBox(height: 22),
          FilledButton.icon(
            onPressed: accepted && !saving ? onAccept : null,
            icon: saving
                ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                : const Icon(Icons.shield_rounded),
            label: Text(context.tr('consentAccept')),
          ),
        ],
      ),
    );
  }
}
