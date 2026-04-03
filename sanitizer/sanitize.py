"""
Sanitizer: context-preserving anonymization for sensitive information.

Unlike simple redaction (which replaces all instances of a pattern with [REDACTED]),
this module tracks unique entities and maps them to consistent placeholders:
  "John Smith" -> "Person A" (everywhere in the document)
  "Jane Doe"   -> "Person B"
  "Acme Corp"  -> "Company A"

This preserves the structure and readability of documents while protecting privacy.
"""

import re
from enum import Enum
from typing import Dict, Match
from dataclasses import dataclass, field


class EntityType(Enum):
    """Categories of sensitive entities to detect and anonymize."""
    PERSON = "person"
    COMPANY = "company"
    API_KEY = "api_key"
    EMAIL = "email"
    PHONE = "phone"
    CREDIT_CARD = "credit_card"
    IP_ADDRESS = "ip_address"
    PASSWORD = "password"
    GENERIC_SECRET = "generic_secret"


@dataclass
class EntityMapping:
    """
    Tracks entity -> placeholder mappings for a single sanitization run.
    
    For each entity type, we maintain a dictionary mapping original values
    to their placeholder replacements. This ensures consistency: the same
    original value always gets the same placeholder within a document.
    """
    # Entity type -> {original_value: placeholder}
    mappings: Dict[EntityType, Dict[str, str]] = field(default_factory=dict)
    
    # Entity type -> counter for generating Placeholder A, B, C...
    counters: Dict[EntityType, int] = field(default_factory=dict)
    
    # Format strings for each entity type (placeholder will be formatted with number)
    formats: Dict[EntityType, str] = field(default_factory=dict)
    
    def __post_init__(self):
        """Initialize default formats if not provided."""
        if not self.formats:
            self.formats = {
                EntityType.PERSON: "Person {}",
                EntityType.COMPANY: "Company {}",
                EntityType.API_KEY: "API_KEY_{}",
                EntityType.EMAIL: "email_{}@example.com",
                EntityType.PHONE: "phone_{}",
                EntityType.CREDIT_CARD: "card_{}",
                EntityType.IP_ADDRESS: "ip_{}",
                EntityType.PASSWORD: "password_{}",
                EntityType.GENERIC_SECRET: "secret_{}",
            }
    
    def get_or_create(self, entity_type: EntityType, original: str) -> str:
        """
        Get the placeholder for an entity, creating one if it doesn't exist.
        
        Args:
            entity_type: The category of entity (PERSON, COMPANY, etc.)
            original: The original sensitive value
            
        Returns:
            The placeholder replacement (e.g., "Person A")
        """
        if entity_type not in self.mappings:
            self.mappings[entity_type] = {}
            self.counters[entity_type] = 0
        
        # Return existing mapping if we already saw this entity
        if original in self.mappings[entity_type]:
            return self.mappings[entity_type][original]
        
        # Create new placeholder
        self.counters[entity_type] += 1
        counter = self.counters[entity_type]
        
        # Convert counter to letters: 1=A, 2=B, 26=Z, 27=AA, etc.
        letters = ""
        n = counter
        while n > 0:
            n, remainder = divmod(n - 1, 26)
            letters = chr(65 + remainder) + letters
        
        placeholder = self.formats[entity_type].format(letters)
        self.mappings[entity_type][original] = placeholder
        
        return placeholder
    
    def get_mapping_report(self) -> Dict[str, Dict[str, str]]:
        """
        Export all mappings as a nested dictionary.
        
        Returns:
            Dictionary of {entity_type: {original: placeholder}}
            Useful for debugging or auditing.
        """
        return {
            etype.value: mapping 
            for etype, mapping in self.mappings.items()
        }


class Sanitizer:
    """
    Main sanitizer class that performs context-preserving anonymization.
    
    Usage:
        sanitizer = Sanitizer()
        result = sanitizer.sanitize("John Smith works at Acme Corp.")
        # Result: "Person A works at Company A."
    """
    
    def __init__(self):
        self.entity_mapping = EntityMapping()
    
    def sanitize(self, text: str) -> str:
        """
        Sanitize text by replacing sensitive entities with consistent placeholders.
        
        Args:
            text: The input text to sanitize
            
        Returns:
            Text with sensitive entities replaced by placeholders
        """
        result = text
        
        # Apply patterns in order (most specific first to avoid partial matches)
        result = self._sanitize_api_keys(result)
        result = self._sanitize_passwords(result)
        result = self._sanitize_emails(result)
        result = self._sanitize_credit_cards(result)
        result = self._sanitize_ip_addresses(result)
        result = self._sanitize_phone_numbers(result)
        result = self._sanitize_companies(result)
        result = self._sanitize_person_names(result)
        
        return result
    
    def _sanitize_api_keys(self, text: str) -> str:
        """Detect and replace API keys / tokens with consistent placeholders."""
        patterns = [
            # GitHub tokens
            (r'ghp_[a-zA-Z0-9]{36}', EntityType.API_KEY),
            (r'gho_[a-zA-Z0-9]{36}', EntityType.API_KEY),
            (r'ghu_[a-zA-Z0-9]{36}', EntityType.API_KEY),
            (r'ghp_[a-zA-Z0-9]{36}', EntityType.API_KEY),
            # OpenAI-style keys
            (r'sk-[a-zA-Z0-9]{20,}', EntityType.API_KEY),
            # AWS access key ID (20 chars, starts with AKIA)
            (r'AKIA[0-9A-Z]{16}', EntityType.API_KEY),
            # Generic long alphanumeric tokens
            (r'\b[A-Za-z0-9_\-]{32,}\b', EntityType.API_KEY),
            # Slack tokens
            (r'xox[baprs]-[0-9A-Za-z\-]+', EntityType.API_KEY),
            # Stripe keys
            (r'sk_(?:live|test)_[0-9a-zA-Z]{24,}', EntityType.API_KEY),
        ]
        
        for pattern, entity_type in patterns:
            def replacer(match: Match) -> str:
                return self.entity_mapping.get_or_create(entity_type, match.group())
            
            text = re.sub(pattern, replacer, text)
        
        return text
    
    def _sanitize_passwords(self, text: str) -> str:
        """Detect and replace passwords in config/value assignments."""
        # Patterns like: password = "secret", api_key: abc123
        patterns = [
            # password = "value" or password: value
            (r'(?:password|passwd|pwd|secret)\s*[:=]\s*["\']?([^\s"\']{4,})["\']?', EntityType.PASSWORD),
        ]
        
        for pattern, entity_type in patterns:
            def replacer(match: Match) -> str:
                value = match.group(1).rstrip(',;.:)]"')
                placeholder = self.entity_mapping.get_or_create(entity_type, value)
                # Replace the whole match to include the key name
                return match.group(0).replace(match.group(1), placeholder)
            
            text = re.sub(pattern, replacer, text)
        
        return text
    
    def _sanitize_emails(self, text: str) -> str:
        """Detect and replace email addresses with consistent placeholders."""
        pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        
        def replacer(match: Match) -> str:
            return self.entity_mapping.get_or_create(EntityType.EMAIL, match.group())
        
        return re.sub(pattern, replacer, text)
    
    def _sanitize_credit_cards(self, text: str) -> str:
        """Detect and replace credit card numbers."""
        # Match 13-19 digits with optional spaces/dashes
        pattern = r'\b(?:\d[-\s]*){13,19}\b'
        
        def replacer(match: Match) -> str:
            # Normalize: remove spaces/dashes for consistent mapping
            normalized = re.sub(r'[-\s]', '', match.group())
            return self.entity_mapping.get_or_create(EntityType.CREDIT_CARD, normalized)
        
        return re.sub(pattern, replacer, text)
    
    def _sanitize_ip_addresses(self, text: str) -> str:
        """Detect and replace IPv4 addresses."""
        pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        
        def replacer(match: Match) -> str:
            return self.entity_mapping.get_or_create(EntityType.IP_ADDRESS, match.group())
        
        return re.sub(pattern, replacer, text)
    
    def _sanitize_phone_numbers(self, text: str) -> str:
        """Detect and replace phone numbers (US and international)."""
        patterns = [
            # US phone: (555) 123-4567 or 555-123-4567 or 5551234567
            r'(?:\+?1[-.\s]*)?\(?\d{3}\)?[-.\s]*\d{3}[-.\s]*\d{4}',
            # International: +44 20 1234 5678
            r'\+\d{1,3}[-.\s]?\d{2,4}[-.\s]?\d{2,4}[-.\s]?\d{2,4}',
        ]
        
        for pattern in patterns:
            def replacer(match: Match) -> str:
                return self.entity_mapping.get_or_create(EntityType.PHONE, match.group())
            
            text = re.sub(pattern, replacer, text)
        
        return text
    
    def _sanitize_companies(self, text: str) -> str:
        """Detect and replace company names."""
        # Pattern: word immediately followed by a company suffix
        # Filter to only match when first word starts with uppercase
        pattern = r'\b([A-Za-z]+)\s+(Inc|LLC|Ltd|Corp|Corporation|Company|Co\.?|GmbH|PLC|SA|AG)\b'
        
        def replacer(match: Match) -> str:
            # Only match if the first word starts with uppercase
            first_word = match.group(1)
            if first_word and first_word[0].isupper():
                return self.entity_mapping.get_or_create(EntityType.COMPANY, match.group())
            return match.group()  # no replacement
        
        return re.sub(pattern, replacer, text, flags=re.IGNORECASE)
    
    def _sanitize_person_names(self, text: str) -> str:
        """
        Detect and replace person names.
        
        This is the trickiest category. We use a simple heuristic:
        - Two or more capitalized words in a row
        - Exclude common patterns that aren't names (e.g., "The United States")
        
        For production, consider using NER (Named Entity Recognition) libraries
        like spaCy for more accurate detection.
        """
        # Match sequences of capitalized words (2+ words)
        # Simple pattern without complex lookbehind
        pattern = r'\b([A-Z][a-z]+(?:\s+[A-Z][a-z]+)+)\b'
        
        # Phrases to skip (not person names)
        skip_phrases = {
            "United States", "United Kingdom", "New York", "Los Angeles",
            "San Francisco", "Northern Ireland", "South Korea", "North Korea",
            "United Nations", "New Zealand", "South Africa", "West Virginia",
            "Real Madrid", "Manchester United", "Los Angeles Lakers",
        }
        
        def replacer(match: Match) -> str:
            name = match.group(1)
            if name in skip_phrases:
                return name
            # Skip if it ends with a company suffix (avoid double-matching "Acme Corp")
            company_suffixes = (r'(?:Inc|LLC|Ltd|Corp|Corporation|Company|Co\.?|GmbH|PLC|SA|AG)$', re.IGNORECASE)
            if re.search(company_suffixes[0], name, company_suffixes[1]):
                return name
            return self.entity_mapping.get_or_create(EntityType.PERSON, name)
        
        return re.sub(pattern, replacer, text)
    
    def get_mapping_report(self) -> Dict[str, Dict[str, str]]:
        """Get a report of all entity mappings created during sanitization."""
        return self.entity_mapping.get_mapping_report()


def sanitize(text: str) -> str:
    """
    Convenience function for quick sanitization.
    
    Args:
        text: Text to sanitize
        
    Returns:
        Sanitized text with placeholders
    """
    sanitizer = Sanitizer()
    return sanitizer.sanitize(text)


def sanitize_with_report(text: str) -> tuple[str, Dict[str, Dict[str, str]]]:
    """
    Sanitize text and return both the result and the mapping report.
    
    Args:
        text: Text to sanitize
        
    Returns:
        Tuple of (sanitized_text, mapping_report)
    """
    sanitizer = Sanitizer()
    result = sanitizer.sanitize(text)
    report = sanitizer.get_mapping_report()
    return result, report