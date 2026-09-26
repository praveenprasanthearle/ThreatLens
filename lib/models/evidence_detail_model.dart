class SenderModel {
  final String displayName;
  final String email;
  final String domain;

  const SenderModel({
    required this.displayName,
    required this.email,
    required this.domain,
  });

  factory SenderModel.fromJson(Map<String, dynamic> json) {
    return SenderModel(
      displayName: json['display_name'] ?? '',
      email: json['email'] ?? '',
      domain: json['domain'] ?? '',
    );
  }
}

class AuthCheckModel {
  final String status;
  final String details;
  final bool passed;
  final String? domain;
  final String? selector;

  const AuthCheckModel({
    required this.status,
    required this.details,
    required this.passed,
    this.domain,
    this.selector,
  });

  factory AuthCheckModel.fromJson(Map<String, dynamic> json) {
    return AuthCheckModel(
      status: json['status'] ?? 'none',
      details: json['details'] ?? '',
      passed: json['passed'] ?? false,
      domain: json['domain'],
      selector: json['selector'],
    );
  }
}

class EmailAuthResultsModel {
  final AuthCheckModel spf;
  final AuthCheckModel dkim;
  final AuthCheckModel dmarc;

  const EmailAuthResultsModel({
    required this.spf,
    required this.dkim,
    required this.dmarc,
  });

  factory EmailAuthResultsModel.fromJson(Map<String, dynamic> json) {
    return EmailAuthResultsModel(
      spf: AuthCheckModel.fromJson(json['spf'] ?? {}),
      dkim: AuthCheckModel.fromJson(json['dkim'] ?? {}),
      dmarc: AuthCheckModel.fromJson(json['dmarc'] ?? {}),
    );
  }
}

class ReceivedHopModel {
  final int hopNumber;
  final String fromHost;
  final String byHost;
  final String protocol;
  final String? ip;
  final bool isPrivateIp;
  final String timestamp;
  final String rawHop;

  const ReceivedHopModel({
    required this.hopNumber,
    required this.fromHost,
    required this.byHost,
    required this.protocol,
    this.ip,
    this.isPrivateIp = false,
    required this.timestamp,
    required this.rawHop,
  });

  factory ReceivedHopModel.fromJson(Map<String, dynamic> json) {
    return ReceivedHopModel(
      hopNumber: (json['hop_number'] as num?)?.toInt() ?? 1,
      fromHost: json['from_host'] ?? 'unknown',
      byHost: json['by_host'] ?? 'unknown',
      protocol: json['protocol'] ?? 'SMTP',
      ip: json['ip'],
      isPrivateIp: json['is_private_ip'] ?? false,
      timestamp: json['timestamp'] ?? '',
      rawHop: json['raw_hop'] ?? '',
    );
  }
}

class ExtractedUrlModel {
  final String originalUrl;
  final String normalizedUrl;
  final String domain;
  final bool isIpAddress;
  final bool isShortener;
  final bool isPunycode;
  final String tld;
  final bool isSuspiciousTld;
  final bool excessiveSubdomains;

  const ExtractedUrlModel({
    required this.originalUrl,
    required this.normalizedUrl,
    required this.domain,
    this.isIpAddress = false,
    this.isShortener = false,
    this.isPunycode = false,
    this.tld = '',
    this.isSuspiciousTld = false,
    this.excessiveSubdomains = false,
  });

  factory ExtractedUrlModel.fromJson(Map<String, dynamic> json) {
    return ExtractedUrlModel(
      originalUrl: json['original_url'] ?? '',
      normalizedUrl: json['normalized_url'] ?? '',
      domain: json['domain'] ?? '',
      isIpAddress: json['is_ip_address'] ?? false,
      isShortener: json['is_shortener'] ?? false,
      isPunycode: json['is_punycode'] ?? false,
      tld: json['tld'] ?? '',
      isSuspiciousTld: json['is_suspicious_tld'] ?? false,
      excessiveSubdomains: json['excessive_subdomains'] ?? false,
    );
  }
}

class AttachmentMetadataModel {
  final String filename;
  final String extension;
  final String contentType;
  final int sizeBytes;
  final String sha256Hash;
  final bool isDangerousType;
  final bool hasDoubleExtension;

  const AttachmentMetadataModel({
    required this.filename,
    required this.extension,
    required this.contentType,
    required this.sizeBytes,
    required this.sha256Hash,
    this.isDangerousType = false,
    this.hasDoubleExtension = false,
  });

  factory AttachmentMetadataModel.fromJson(Map<String, dynamic> json) {
    return AttachmentMetadataModel(
      filename: json['filename'] ?? '',
      extension: json['extension'] ?? '',
      contentType: json['content_type'] ?? '',
      sizeBytes: (json['size_bytes'] as num?)?.toInt() ?? 0,
      sha256Hash: json['sha256_hash'] ?? '',
      isDangerousType: json['is_dangerous_type'] ?? false,
      hasDoubleExtension: json['has_double_extension'] ?? false,
    );
  }
}

class EvidenceDetailModel {
  final String id;
  final String investigationId;
  final String evidenceType;
  final String? filename;
  final int? fileSize;
  final String? sha256Hash;
  final String processingStatus;
  final DateTime createdAt;
  final Map<String, dynamic>? parsedData;

  const EvidenceDetailModel({
    required this.id,
    required this.investigationId,
    required this.evidenceType,
    this.filename,
    this.fileSize,
    this.sha256Hash,
    required this.processingStatus,
    required this.createdAt,
    this.parsedData,
  });

  factory EvidenceDetailModel.fromJson(Map<String, dynamic> json) {
    return EvidenceDetailModel(
      id: json['id'] ?? '',
      investigationId: json['investigation_id'] ?? '',
      evidenceType: json['evidence_type'] ?? 'EML',
      filename: json['filename'],
      fileSize: (json['file_size'] as num?)?.toInt(),
      sha256Hash: json['sha256_hash'],
      processingStatus: json['processing_status'] ?? 'PARSED',
      createdAt: json['created_at'] != null ? DateTime.parse(json['created_at']) : DateTime.now(),
      parsedData: json['parsed_data'],
    );
  }

  List<ReceivedHopModel> get receivedHops {
    final chain = parsedData?['received_chain'];
    if (chain is List) {
      return chain
          .map((h) => ReceivedHopModel.fromJson(Map<String, dynamic>.from(h as Map)))
          .toList();
    }
    return const [];
  }
}
