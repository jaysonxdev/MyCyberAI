import 'package:flutter/material.dart';
import '../services/storage_service.dart';
import '../services/sync_service.dart';

class SettingsScreen extends StatefulWidget {
  final OfflineStorageService storageService;
  final DesktopSyncService syncService;

  const SettingsScreen({
    Key? key,
    required this.storageService,
    required this.syncService,
  }) : super(key: key);

  @override
  State<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends State<SettingsScreen> {
  void _save(void Function() save) {
    try {save();setState(() {});} catch (_) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Progress could not be saved. Existing storage was preserved.')));
    }
  }

  @override
  Widget build(BuildContext context) {
    final prefs = widget.storageService.currentProfile.preferences;

    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        const Text('Preferences & Storage', style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
        const SizedBox(height: 12),

        // Dark Mode Tile
        SwitchListTile(
          title: const Text('Dark Theme'),
          subtitle: const Text('Cybersecurity dark palette', style: TextStyle(fontSize: 12, color: Color(0xFF94A3B8))),
          value: prefs.darkMode,
          activeColor: const Color(0xFF00E5FF),
          onChanged: (val) => _save(() => widget.storageService.updatePreferences(darkMode: val)),
        ),

        // Low Memory Mode Tile
        SwitchListTile(
          title: const Text('Low Memory Mode'),
          subtitle: const Text('Reduce memory footprint for low-end Android devices', style: TextStyle(fontSize: 12, color: Color(0xFF94A3B8))),
          value: prefs.lowMemoryMode,
          activeColor: const Color(0xFF10B981),
          onChanged: (val) => _save(() => widget.storageService.updatePreferences(lowMemoryMode: val)),
        ),

        // Offline Only Tile
        SwitchListTile(
          title: const Text('Enforce Strict Offline Mode'),
          subtitle: const Text('Prevents all external network socket operations', style: TextStyle(fontSize: 12, color: Color(0xFF94A3B8))),
          value: prefs.offlineCacheOnly,
          activeColor: const Color(0xFF10B981),
          onChanged: (val) => _save(() => widget.storageService.updatePreferences(offlineCacheOnly: val)),
        ),

        const Divider(color: Color(0xFF334155), height: 32),

        // Desktop Synchronization Section (Mission 5)
        const Text('Future Desktop Synchronization', style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
        const SizedBox(height: 8),
        Container(
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: const Color(0xFF151D2A),
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: const Color(0xFF334155)),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Icon(
                    widget.syncService.syncEnabled ? Icons.sync : Icons.sync_disabled,
                    color: widget.syncService.syncEnabled ? const Color(0xFF00E5FF) : const Color(0xFF94A3B8),
                  ),
                  const SizedBox(width: 8),
                  Text(
                    widget.syncService.syncEnabled ? 'Sync Enabled (Mock Transport)' : 'Sync Disabled by Default',
                    style: TextStyle(
                      fontWeight: FontWeight.bold,
                      color: widget.syncService.syncEnabled ? const Color(0xFF00E5FF) : const Color(0xFF94A3B8),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              const Text(
                'Desktop sync requires explicit device pairing, mutual token authorization, and conflict resolution. Network transport is disabled in this phase.',
                style: TextStyle(fontSize: 12, color: Color(0xFF94A3B8)),
              ),
              const SizedBox(height: 12),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: const Text('Allow Sync Pairing'),
                subtitle: const Text('Enable pairing protocols (Mock only)', style: TextStyle(fontSize: 11)),
                value: widget.syncService.syncEnabled,
                activeColor: const Color(0xFF00E5FF),
                onChanged: (val) {
                  setState(() {
                    widget.syncService.syncEnabled = val;
                    if (!val) {
                      widget.syncService.disconnectAndPurge();
                    }
                  });
                },
              ),
              if (widget.syncService.syncEnabled) ...[
                const SizedBox(height: 8),
                ElevatedButton.icon(
                  style: ElevatedButton.styleFrom(
                    backgroundColor: const Color(0xFF00E5FF),
                    foregroundColor: Colors.black,
                  ),
                  icon: const Icon(Icons.qr_code_scanner),
                  label: const Text('Generate Pairing Request'),
                  onPressed: () {
                    final code = widget.syncService.requestPairing('android-companion-dev-01');
                    ScaffoldMessenger.of(context).showSnackBar(
                      SnackBar(content: Text('Pairing Verification Code: $code')),
                    );
                  },
                ),
              ],
            ],
          ),
        ),

        const Divider(color: Color(0xFF334155), height: 32),

        // Reset Cache
        ListTile(
          leading: const Icon(Icons.delete_outline, color: Color(0xFFEF4444)),
          title: const Text('Reset Learning Progress', style: TextStyle(color: Color(0xFFEF4444))),
          subtitle: const Text('Clears local lesson completions and quiz scores', style: TextStyle(fontSize: 12, color: Color(0xFF94A3B8))),
          onTap: () {
            widget.storageService.resetProgressSafely();
            ScaffoldMessenger.of(context).showSnackBar(
              const SnackBar(content: Text('Local learning progress reset to zero.')),
            );
          },
        ),
      ],
    );
  }
}
