"""
File Management and Analysis Module

HACKER: Files discoevered during enumeration often contain
- Credentials in plaintext (config files, scripts)
- Network Diagrams (PDFs, images)
- User information (spreadsheets, documents)
- Backup archives with sensitive data
- Source code with hardcoded credentials
- METADATA: username, software versions, file paths, systeminfo

CODING: This module provides:
- Centralized file tracking across all sources (SMB Spider, FTP, web downloads)
- Intelligent file categorization by type and content
- Keyword-baded search and content analysis
- PDF/DOCX/XLSX parsing for text extraction
- Pattern matching for credentials, emails, IPs, etc
- EXIF/Metadata extraction (like exiftool)
"""

import os
import re
import json
import mimetypes
from pathlib import Path
from collections import defaultdict
from .colors import success, error, warning, info, vuln, pwned
import hashlib
from datetime import datetime
from traceback import print_exc


#HACKER: Import libraries for metadata extraction
try:
    from PIL import Image
    from PIL.ExifTags import TAGS, GPSTAGS
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False

try:
    import PyPDF2
    PYPDF2_AVAILABLE = True
except ImportError:
    PYPDF2_AVAILABLE = False
    
try:
    from docx import Document
    DOCX_AVAILABLE = True
except ImportError:
    DOCX_AVAILABLE = False
    
try:
    from openpyxl import load_workbook
    OPENPYXL_AVAILABLE = True
except ImportError:
    OPENPYXL_AVAILABLE = False

class FileManager:
    """
    Manages discovered files and provides analysis capabilities

    HACKER: think of this as a "loot organizer" it tracks every file we discover, categorizes them
    and makes them searchable

    CODING: Intergrate with Target objects to manipulate state
    
    """

    def __init__(self, target):
        self.target = target
        self.ip = target.ip

        #HACKER: Base directory for all donwload/extracted files
        self.files_dir = Path(f"enumeration/{self.ip}/files")
        self.files_dir.mkdir(parents=True, exist_ok=True)

        #HACKER: initialize file tracking structures if not present in Target
        if not hasattr(self.target, 'all_found_files'):
            self.target.all_found_files = {} #already in Target.__init__
            
        if not hasattr(self.target, 'files_by_extension'):
            self.target.files_by_extension = defaultdict(list) # Already in Targets.__init__

        if not hasattr(self.target, 'files_by_keywords'):
            self.target.files_by_keywords = defaultdict(list) # Already in Target.__init__ 

        #HACKER: Add metadata tracking
        if not hasattr(self.target, 'files_with_metadata'):
            self.target.files_with_metadata = {} #{file_path: extracted_metadata}

        if not hasattr(self.target, "metadata_by_type"):
            self.target.metadata_by_type = defaultdict(list) #{'author': [files], 'creator': [files]}

        #HACKER: Interesting filename patterns to watch for
        self.interesting_patterns = {
            'password', 'passwd', 'pwd', 'secret', 'credential', 'cred',
            'backup', 'config', 'conf', 'settings', 'key', 'token', 'api',
            'admin', 'root', 'user', 'account', 'login', 'auth',
            'database', 'db', 'sql', 'dump', 'export',
            'private', 'confidential', 'sensitive', 'internal'
            'notice', 'upgrade'
        }

        print(success(f"[FILE] FIle Manager initialized for: {self.ip}"))

    def add_file(self, file_path, source, metadata=None, parse_file=True, max_parse_size_mb=10):
        """
        Add a file to tracking system with automatic categorization
        
        HACKER: This is the main entry point - call this whenever you discover
        a file from ANY source (SMB spider, FTP, web scraping, etc.)
        This assumes the file is ALREADY DOWNLOADED locally.
        
        Args:
            file_path: Path to the file (can be relative or absolute)
            source: Where file came from (e.g., 'smb_spider', 'ftp', 'web')
            metadata: Optional dict with additional info (size, permissions, etc.)
            parse_file: If True, extract metadata and scan for secrets (default: True)
            max_parse_size_mb: Skip parsing/metadata extraction for files larger than this (default: 10MB)
        
        Returns:
            Dictionary with file information
        """
        try:
            #CODING: Convert to Path object for easier manipulation
            file_path = Path(file_path)
            
            if not file_path.exists():
                print(warning(f"[FILE] File not found: {file_path}"))
                return None
            
            #HACKER: Check file size
            file_size = file_path.stat().st_size
            file_size_mb = file_size / 1024 / 1024
            
            #HACKER: Determine if we should parse this file based on size
            should_parse = parse_file and (file_size_mb <= max_parse_size_mb)
            
            if parse_file and not should_parse:
                print(info(f"[FILE] Skipping parse for large file: {file_path.name} ({file_size_mb:.2f} MB > {max_parse_size_mb} MB)"))
            
            #HACKER: Calculate file hashes (always do this, it's fast)
            file_hashes = self._calculate_hashes(file_path)
            
            #HACKER: Extract basic file information
            file_info = {
                'path': str(file_path.absolute()),
                'name': file_path.name,
                'extension': file_path.suffix.lower(),
                'size': file_size,
                'size_mb': file_size_mb,
                'source': source,
                'mime_type': mimetypes.guess_type(str(file_path))[0] or 'unknown',
                'created': datetime.fromtimestamp(file_path.stat().st_ctime).isoformat(),
                'modified': datetime.fromtimestamp(file_path.stat().st_mtime).isoformat(),
                'md5': file_hashes['md5'],
                'sha256': file_hashes['sha256'],
                'parsed': should_parse,
                'metadata': metadata or {}
            }
            
            #HACKER: Extract metadata from the file itself ONLY if under size limit
            if should_parse:
                extracted_metadata = self.extract_metadata(file_path)
                if extracted_metadata:
                    file_info['extracted_metadata'] = extracted_metadata
                    self.target.files_with_metadata[str(file_path)] = extracted_metadata
                    
                    #HACKER: Index by metadata fields (author, creator, etc.)
                    self._index_metadata(file_info, extracted_metadata)
            else:
                file_info['extracted_metadata'] = None
                file_info['skip_reason'] = f'File too large for parsing ({file_size_mb:.2f} MB)'
            
            #HACKER: Add to main file registry (always track it, even if not parsed)
            self.target.all_found_files[str(file_path)] = file_info
            
            #HACKER: Index by extension for quick lookups
            self.target.files_by_extension[file_info['extension']].append(file_info)
            
            #HACKER: Check for interesting keywords in filename (always do this, it's fast)
            self._check_filename_keywords(file_info)
            
            #HACKER: Special handling for specific file types (ONLY if parsing enabled and under size limit)
            if should_parse:
                if file_info['extension'] in ['.jpg', '.jpeg', '.png', '.gif', '.bmp', '.tiff']:
                    self._add_image_file(file_info)
                elif file_info['extension'] == '.pdf':
                    self._add_pdf_file(file_info)
                elif file_info['extension'] in ['.docx', '.doc']:
                    self._add_document_file(file_info)
                elif file_info['extension'] in ['.xlsx', '.xls', '.csv']:
                    self._add_spreadsheet_file(file_info)
                elif file_info['extension'] in ['.txt', '.log', '.conf', '.config', '.ini', '.xml', '.json', '.yaml', '.yml']:
                    self._add_text_file(file_info)
                elif file_info['extension'] in ['.ps1', '.bat', '.sh', '.py', '.pl', '.rb']:
                    self._add_script_file(file_info)
            
            status = "parsed" if should_parse else "tracked only"
            print(success(f"[FILE] Added ({status}): {file_info['name']} ({file_info['size_mb']:.2f} MB) from {source}"))
            
            return file_info
            
        except Exception as e:
            print(error(f"[FILE] Failed to add file {file_path}: {e}"))
            import traceback
            traceback.print_exc()
            return None
    
    def _calculate_hashes(self, file_path):
        """
        Calculate MD5 and SHA256 hashes for file integrity
        
        HACKER: Useful for:
        - Deduplication (same file in multiple locations)
        - Integrity verification
        - Malware/IOC comparison
        - Reporting
        
        Args:
            file_path: Path to file
        
        Returns:
            Dictionary with 'md5' and 'sha256' keys
        """
        import hashlib
        
        md5_hash = hashlib.md5()
        sha256_hash = hashlib.sha256()
        
        try:
            with open(file_path, 'rb') as f:
                #CODING: Read in chunks to handle large files
                for chunk in iter(lambda: f.read(8192), b''):
                    md5_hash.update(chunk)
                    sha256_hash.update(chunk)
            
            return {
                'md5': md5_hash.hexdigest(),
                'sha256': sha256_hash.hexdigest()
            }
        except Exception as e:
            print(warning(f"[FILE] Failed to calculate hashes for {file_path.name}: {e}"))
            return {'md5': None, 'sha256': None}
    
    def extract_metadata(self, file_path):
        """
        Extract metadata from files (like exiftool)
        
        HACKER: Metadata reveals:
        - Usernames (file authors, creators)
        - Software versions (potential vulnerabilities)
        - Internal file paths (network shares, system structure)
        - Timestamps (when documents were created/modified)
        - GPS coordinates (from images)
        - Comments and keywords
        
        Args:
            file_path: Path to file
        
        Returns:
            Dictionary of extracted metadata or None
        """
        file_path = Path(file_path)
        extension = file_path.suffix.lower()
        
        try:
            #HACKER: Route to appropriate extractor based on file type
            if extension in ['.jpg', '.jpeg', '.png', '.gif', '.bmp', '.tiff']:
                return self._extract_image_metadata(file_path)
            elif extension == '.pdf':
                return self._extract_pdf_metadata(file_path)
            elif extension in ['.docx']:
                return self._extract_docx_metadata(file_path)
            elif extension in ['.xlsx']:
                return self._extract_xlsx_metadata(file_path)
            else:
                #HACKER: Generic file metadata (timestamps, permissions, etc.)
                return self._extract_generic_metadata(file_path)
        
        except Exception as e:
            print(warning(f"[FILE] Failed to extract metadata from {file_path.name}: {e}"))
            return None
    
    def _extract_image_metadata(self, file_path):
        """
        Extract EXIF metadata from images
        
        HACKER: Image EXIF data can reveal:
        - Camera make/model (identifies device type)
        - GPS coordinates (physical location where photo was taken)
        - Software used (Photoshop version, etc.)
        - Creation date
        - Copyright/author information
        
        Args:
            file_path: Path to image file
        
        Returns:
            Dictionary of EXIF data
        """
        if not PIL_AVAILABLE:
            return None
        
        try:
            image = Image.open(file_path)
            exif_data = {}
            
            #HACKER: Get EXIF data if available
            exif = image._getexif()
            
            if exif:
                for tag_id, value in exif.items():
                    tag = TAGS.get(tag_id, tag_id)
                    
                    #HACKER: Handle GPS data specially
                    if tag == 'GPSInfo':
                        gps_data = {}
                        for gps_tag_id in value:
                            gps_tag = GPSTAGS.get(gps_tag_id, gps_tag_id)
                            gps_data[gps_tag] = value[gps_tag_id]
                        exif_data['GPSInfo'] = gps_data
                    else:
                        #CODING: Convert bytes to string for JSON serialization
                        if isinstance(value, bytes):
                            try:
                                value = value.decode('utf-8', errors='ignore')
                            except:
                                value = str(value)
                        exif_data[tag] = value
                
                #HACKER: Add basic image info
                exif_data['format'] = image.format
                exif_data['mode'] = image.mode
                exif_data['size'] = f"{image.size[0]}x{image.size[1]}"
                
                #HACKER: Check for interesting metadata
                interesting_fields = ['Artist', 'Copyright', 'Software', 'Make', 'Model', 'DateTime']
                found_interesting = [field for field in interesting_fields if field in exif_data]
                
                if found_interesting:
                    print(vuln(f"[FILE] Found interesting EXIF data in {file_path.name}: {', '.join(found_interesting)}"))
                
                if 'GPSInfo' in exif_data:
                    print(pwned(f"[FILE] GPS coordinates found in {file_path.name}!"))
                
                return exif_data
            
            return None
            
        except Exception as e:
            print(warning(f"[FILE] EXIF extraction failed for {file_path.name}: {e}"))
            return None
    
    def _extract_pdf_metadata(self, file_path):
        """
        Extract metadata from PDF files
        
        HACKER: PDF metadata reveals:
        - Author name (potential username)
        - Creator software (PDF version, tool used)
        - Creation/modification dates
        - Title, subject, keywords
        - Producer (software that created the PDF)
        
        Args:
            file_path: Path to PDF file
        
        Returns:
            Dictionary of PDF metadata
        """
        if not PYPDF2_AVAILABLE:
            return None
        
        try:
            import PyPDF2
            with open(file_path, 'rb') as f:
                pdf_reader = PyPDF2.PdfReader(f)
                
                metadata = {}
                
                #HACKER: Extract document info
                if pdf_reader.metadata:
                    for key, value in pdf_reader.metadata.items():
                        #CODING: Remove the leading '/' from keys
                        clean_key = key.replace('/', '')
                        metadata[clean_key] = str(value)
                
                #HACKER: Add page count
                metadata['page_count'] = len(pdf_reader.pages)
                
                #HACKER: Check for interesting metadata
                interesting_fields = ['Author', 'Creator', 'Producer', 'Title']
                found_interesting = [field for field in interesting_fields if field in metadata and metadata[field]]
                
                if found_interesting:
                    print(vuln(f"[FILE] Found PDF metadata in {file_path.name}:"))
                    for field in found_interesting:
                        print(info(f"[FILE]   - {field}: {metadata[field]}"))
                
                return metadata
        
        except Exception as e:
            print(warning(f"[FILE] PDF metadata extraction failed for {file_path.name}: {e}"))
            return None
    
    def _extract_docx_metadata(self, file_path):
        """
        Extract metadata from DOCX files
        
        HACKER: Office document metadata reveals:
        - Author/creator names (potential usernames)
        - Company name (organization info)
        - Last modified by (another username)
        - Document statistics (revision count, edit time)
        - Template used (could reveal internal templates)
        
        Args:
            file_path: Path to DOCX file
        
        Returns:
            Dictionary of document metadata
        """
        if not DOCX_AVAILABLE:
            return None
        
        try:
            doc = Document(file_path)
            core_props = doc.core_properties
            
            metadata = {
                'author': core_props.author,
                'category': core_props.category,
                'comments': core_props.comments,
                'created': core_props.created.isoformat() if core_props.created else None,
                'identifier': core_props.identifier,
                'keywords': core_props.keywords,
                'language': core_props.language,
                'last_modified_by': core_props.last_modified_by,
                'modified': core_props.modified.isoformat() if core_props.modified else None,
                'revision': core_props.revision,
                'subject': core_props.subject,
                'title': core_props.title,
                'version': core_props.version,
            }
            
            #HACKER: Remove None values
            metadata = {k: v for k, v in metadata.items() if v}
            
            #HACKER: Check for interesting metadata
            if metadata.get('author') or metadata.get('last_modified_by'):
                print(vuln(f"[FILE] Found DOCX metadata in {file_path.name}:"))
                if metadata.get('author'):
                    print(info(f"[FILE]   - Author: {metadata['author']}"))
                if metadata.get('last_modified_by'):
                    print(info(f"[FILE]   - Last Modified By: {metadata['last_modified_by']}"))
            
            return metadata
        
        except Exception as e:
            print(warning(f"[FILE] DOCX metadata extraction failed for {file_path.name}: {e}"))
            return None
    
    def _extract_xlsx_metadata(self, file_path):
        """
        Extract metadata from Excel files
        
        Args:
            file_path: Path to XLSX file
        
        Returns:
            Dictionary of spreadsheet metadata
        """
        if not OPENPYXL_AVAILABLE:
            return None
        
        try:
            wb = load_workbook(file_path, read_only=True, keep_links=False)
            props = wb.properties
            
            metadata = {
                'creator': props.creator,
                'title': props.title,
                'subject': props.subject,
                'description': props.description,
                'keywords': props.keywords,
                'category': props.category,
                'last_modified_by': props.lastModifiedBy,
                'created': props.created.isoformat() if props.created else None,
                'modified': props.modified.isoformat() if props.modified else None,
                'sheet_count': len(wb.sheetnames),
                'sheet_names': wb.sheetnames,
            }
            
            #HACKER: Remove None values
            metadata = {k: v for k, v in metadata.items() if v}
            
            #HACKER: Check for interesting metadata
            if metadata.get('creator') or metadata.get('last_modified_by'):
                print(vuln(f"[FILE] Found XLSX metadata in {file_path.name}:"))
                if metadata.get('creator'):
                    print(info(f"[FILE]   - Creator: {metadata['creator']}"))
                if metadata.get('last_modified_by'):
                    print(info(f"[FILE]   - Last Modified By: {metadata['last_modified_by']}"))
            
            wb.close()
            return metadata
        
        except Exception as e:
            print(warning(f"[FILE] XLSX metadata extraction failed for {file_path.name}: {e}"))
            return None
    
    def _extract_generic_metadata(self, file_path):
        """
        Extract generic file metadata (timestamps, permissions, etc.)
        
        Args:
            file_path: Path to file
        
        Returns:
            Dictionary of generic metadata
        """
        try:
            stat = file_path.stat()
            
            metadata = {
                'size_bytes': stat.st_size,
                'created': datetime.fromtimestamp(stat.st_ctime).isoformat(),
                'modified': datetime.fromtimestamp(stat.st_mtime).isoformat(),
                'accessed': datetime.fromtimestamp(stat.st_atime).isoformat(),
                'permissions': oct(stat.st_mode)[-3:],
                'owner_uid': stat.st_uid,
                'group_gid': stat.st_gid,
            }
            
            return metadata
        
        except Exception as e:
            print(warning(f"[FILE] Generic metadata extraction failed: {e}"))
            return None
    
    def _index_metadata(self, file_info, metadata):
        """
        Index files by metadata fields for searching
        
        HACKER: This allows queries like:
        - "Show me all files created by user 'jdoe'"
        - "Find all documents from 'Acme Corp'"
        
        Args:
            file_info: File information dictionary
            metadata: Extracted metadata dictionary
        """
        #HACKER: Index by author/creator
        for field in ['author', 'Author', 'creator', 'Creator', 'last_modified_by', 'lastModifiedBy']:
            if field in metadata and metadata[field]:
                username = str(metadata[field]).strip()
                if username:
                    self.target.metadata_by_type[f'user:{username}'].append(file_info)
        
        #HACKER: Index by software/producer
        for field in ['Software', 'Creator', 'Producer']:
            if field in metadata and metadata[field]:
                software = str(metadata[field]).strip()
                if software:
                    self.target.metadata_by_type[f'software:{software}'].append(file_info)
    
    def _check_filename_keywords(self, file_info):
        """
        Check if filename contains interesting keywords
        
        HACKER: Files with 'password' or 'backup' in the name are HIGH VALUE
        We index these separately for quick access
        
        Args:
            file_info: File information dictionary
        """
        filename_lower = file_info['name'].lower()
        
        for keyword in self.interesting_patterns:
            if keyword in filename_lower:
                self.target.files_by_keywords[keyword].append(file_info)
                print(vuln(f"[FILE] Found interesting keyword '{keyword}' in: {file_info['name']}"))
    
    def _add_image_file(self, file_info):
        """Track image files"""
        if not hasattr(self.target, 'image_files'):
            self.target.image_files = {}
        self.target.image_files[file_info['path']] = file_info
        print(info(f"[FILE] Image tracked: {file_info['name']}"))
    
    def _add_pdf_file(self, file_info):
        """Track PDF files"""
        if not hasattr(self.target, 'pdf_files'):
            self.target.pdf_files = {}
        self.target.pdf_files[file_info['path']] = file_info
        print(info(f"[FILE] PDF tracked: {file_info['name']}"))
    
    def _add_document_file(self, file_info):
        """Track Word documents"""
        if not hasattr(self.target, 'document_files'):
            self.target.document_files = {}
        self.target.document_files[file_info['path']] = file_info
        print(info(f"[FILE] Document tracked: {file_info['name']}"))
    
    def _add_spreadsheet_file(self, file_info):
        """Track spreadsheets"""
        if not hasattr(self.target, 'spreadsheet_files'):
            self.target.spreadsheet_files = {}
        self.target.spreadsheet_files[file_info['path']] = file_info
        print(info(f"[FILE] Spreadsheet tracked: {file_info['name']}"))
    
    def _add_text_file(self, file_info):
        """Track text/config files and scan for secrets"""
        if not hasattr(self.target, 'text_files'):
            self.target.text_files = {}
        self.target.text_files[file_info['path']] = file_info
        
        #HACKER: Automatically scan text files for secrets
        self.scan_file_for_secrets(file_info['path'])
    
    def _add_script_file(self, file_info):
        """Track script files"""
        if not hasattr(self.target, 'script_files'):
            self.target.script_files = {}
        self.target.script_files[file_info['path']] = file_info
        print(vuln(f"[FILE] Script file found (check for creds): {file_info['name']}"))
        
        #HACKER: Scripts are high-value, scan immediately
        self.scan_file_for_secrets(file_info['path'])
    
    def import_from_spider(self, max_parse_size_mb=10, skip_extensions=None, parse_files=True):
        """
        Import all files discovered by SMB spider (already downloaded locally)
        
        HACKER: After SMB spidering, call this to add all downloaded files
        to the file tracking system for analysis
        
        Args:
            max_parse_size_mb: Skip metadata extraction/parsing for files larger than this (default: 10MB)
            skip_extensions: List of extensions to completely skip (e.g., ['.exe', '.dll'])
            parse_files: If True, extract metadata and scan for secrets (default: True)
        
        Returns:
            Dictionary with import statistics
        """
        print(info("[FILE] Importing files from SMB spider..."))
        
        spider_dir = Path(f"enumeration/{self.ip}/spidered_files")
        
        if not spider_dir.exists():
            print(warning("[FILE] No spidered files directory found"))
            return {
                'total': 0, 
                'imported': 0, 
                'skipped': 0, 
                'parsed': 0, 
                'tracked_only': 0,
                'skipped_extension': 0,
                'total_size_mb': 0,
                'parsed_size_mb': 0
            }
        
        stats = {
            'total': 0,
            'imported': 0,
            'skipped': 0,
            'parsed': 0,
            'tracked_only': 0,
            'skipped_extension': 0,
            'total_size_mb': 0,
            'parsed_size_mb': 0
        }
        
        skip_extensions = skip_extensions or []
        skip_extensions = [ext.lower() if ext.startswith('.') else f'.{ext.lower()}' for ext in skip_extensions]
        
        #HACKER: Walk through all spidered files
        for file_path in spider_dir.rglob('*'):
            if file_path.is_file():
                stats['total'] += 1
                
                try:
                    #CODING: Check file size
                    file_size_mb = file_path.stat().st_size / 1024 / 1024
                    stats['total_size_mb'] += file_size_mb
                    
                    #HACKER: Skip if extension is in skip list (don't even track these)
                    if file_path.suffix.lower() in skip_extensions:
                        print(info(f"[FILE] Skipping excluded extension: {file_path.name}"))
                        stats['skipped'] += 1
                        stats['skipped_extension'] += 1
                        continue
                    
                    #CODING: Extract share and relative path from full path
                    parts = file_path.relative_to(spider_dir).parts
                    share = parts[0] if parts else "unknown"
                    
                    metadata = {
                        'share': share,
                        'original_path': str(file_path.relative_to(spider_dir))
                    }
                    
                    #HACKER: Add file with size-based parsing control
                    result = self.add_file(
                        file_path, 
                        'smb_spider', 
                        metadata,
                        parse_file=parse_files,
                        max_parse_size_mb=max_parse_size_mb
                    )
                    
                    if result:
                        stats['imported'] += 1
                        
                        #HACKER: Track whether it was parsed or just tracked
                        if result.get('parsed'):
                            stats['parsed'] += 1
                            stats['parsed_size_mb'] += file_size_mb
                        else:
                            stats['tracked_only'] += 1
                    else:
                        stats['skipped'] += 1
                    
                except Exception as e:
                    print(warning(f"[FILE] Failed to import {file_path}: {e}"))
                    stats['skipped'] += 1
        
        print(success(f"[FILE] Import complete:"))
        print(info(f"[FILE]   Total files found: {stats['total']}"))
        print(info(f"[FILE]   Imported: {stats['imported']} ({stats['total_size_mb']:.2f} MB total)"))
        print(info(f"[FILE]     - Fully parsed: {stats['parsed']} ({stats['parsed_size_mb']:.2f} MB)"))
        print(info(f"[FILE]     - Tracked only (too large): {stats['tracked_only']}"))
        if stats['skipped'] > 0:
            print(info(f"[FILE]   Skipped: {stats['skipped']}"))
            if stats['skipped_extension'] > 0:
                print(info(f"[FILE]     - Excluded extension: {stats['skipped_extension']}"))
        
        return stats
    
    def scan_file_for_secrets(self, file_path, max_size_mb=10):
        """
        Scan a file for credentials, API keys, and other secrets
        
        HACKER: This is the MONEY SHOT - finding credentials in files
        Common patterns we search for:
        - password = "..."
        - api_key = ...
        - Bearer tokens
        - Private keys
        - Database connection strings
        
        Args:
            file_path: Path to file to scan
            max_size_mb: Skip files larger than this (default 10MB)
        
        Returns:
            List of findings
        """
        try:
            import re
            import json
            
            file_path = Path(file_path)
            
            #CODING: Skip large files (could be slow)
            if file_path.stat().st_size > (max_size_mb * 1024 * 1024):
                print(info(f"[FILE] Skipping large file for secret scan: {file_path.name}"))
                return []
            
            #CODING: Skip binary files
            if file_path.suffix.lower() in ['.exe', '.dll', '.bin', '.zip', '.rar', '.7z']:
                return []
            
            #HACKER: Read file content
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
            except Exception as e:
                print(warning(f"[FILE] Could not read {file_path.name}: {e}"))
                return []
            
            #HACKER: Regex patterns for common credential formats
            patterns = {
                'password': r'(?i)(password|passwd|pwd)\s*[=:]\s*["\']?([^\s"\']+)["\']?',
                'api_key': r'(?i)(api[_-]?key|apikey)\s*[=:]\s*["\']?([^\s"\']+)["\']?',
                'secret': r'(?i)(secret|secret[_-]?key)\s*[=:]\s*["\']?([^\s"\']+)["\']?',
                'token': r'(?i)(token|access[_-]?token|bearer)\s*[=:]\s*["\']?([^\s"\']+)["\']?',
                'private_key': r'-----BEGIN (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----',
                'connection_string': r'(?i)(server|host|data\s*source)\s*=.*?(password|pwd)\s*=\s*([^;"\'\s]+)',
                'email': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
                'ipv4': r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
                'username': r'(?i)(username|user|login)\s*[=:]\s*["\']?([^\s"\']+)["\']?',
            }
            
            findings = []
            
            for pattern_name, pattern in patterns.items():
                matches = re.finditer(pattern, content)
                for match in matches:
                    finding = {
                        'type': pattern_name,
                        'match': match.group(0),
                        'file': str(file_path),
                        'line_number': content[:match.start()].count('\n') + 1
                    }
                    findings.append(finding)
            
            if findings:
                print(pwned(f"[FILE] Found {len(findings)} potential secrets in {file_path.name}!"))
                
                #HACKER: Show unique secret types found
                secret_types = set(f['type'] for f in findings)
                for secret_type in secret_types:
                    count = sum(1 for f in findings if f['type'] == secret_type)
                    print(vuln(f"[FILE]   - {secret_type}: {count} occurrence(s)"))
                
                #CODING: Save findings to separate JSON file
                findings_file = file_path.parent / f"{file_path.name}.secrets.json"
                with open(findings_file, 'w') as f:
                    json.dump(findings, f, indent=2)
                
                print(success(f"[FILE] Secrets saved: {findings_file}"))
            
            return findings
            
        except Exception as e:
            print(error(f"[FILE] Error scanning {file_path}: {e}"))
            return []
    
    def filter_files_by_size(self, min_size_mb=None, max_size_mb=None):
        """
        Filter files by size constraints
        
        Args:
            min_size_mb: Minimum file size in MB (inclusive)
            max_size_mb: Maximum file size in MB (inclusive)
        
        Returns:
            List of file info dictionaries matching size criteria
        """
        filtered = []
        
        for file_path, file_info in self.target.all_found_files.items():
            size_mb = file_info.get('size_mb', 0)
            
            if min_size_mb is not None and size_mb < min_size_mb:
                continue
            
            if max_size_mb is not None and size_mb > max_size_mb:
                continue
            
            filtered.append(file_info)
        
        return filtered
    
    def get_large_files(self, threshold_mb=10):
        """Get all files larger than threshold"""
        large_files = self.filter_files_by_size(min_size_mb=threshold_mb)
        return sorted(large_files, key=lambda x: x['size_mb'], reverse=True)
    
    def get_small_files(self, threshold_mb=1):
        """Get all files smaller than threshold"""
        return self.filter_files_by_size(max_size_mb=threshold_mb)
    
    def search_by_metadata(self, field, value):
        """Search files by metadata field"""
        search_key = f'{field}:{value}'
        return self.target.metadata_by_type.get(search_key, [])
    
    def search_by_keyword(self, keyword):
        """Find all files containing keyword in filename"""
        keyword_lower = keyword.lower()
        matches = []
        
        for file_path, file_info in self.target.all_found_files.items():
            if keyword_lower in file_info['name'].lower():
                matches.append(file_info)
        
        return matches
    
    def search_by_extension(self, extension):
        """Get all files with specific extension"""
        if not extension.startswith('.'):
            extension = f'.{extension}'
        
        return self.target.files_by_extension.get(extension.lower(), [])
    
    def get_statistics(self):
        """Get file statistics"""
        total_size = sum(f['size'] for f in self.target.all_found_files.values())
        
        stats = {
            'total_files': len(self.target.all_found_files),
            'total_size_mb': total_size / 1024 / 1024,
            'by_extension': {ext: len(files) for ext, files in self.target.files_by_extension.items()},
            'by_source': {},
            'interesting_keywords': {kw: len(files) for kw, files in self.target.files_by_keywords.items()},
            'files_with_metadata': len(self.target.files_with_metadata) if hasattr(self.target, 'files_with_metadata') else 0,
            'metadata_fields': list(self.target.metadata_by_type.keys()) if hasattr(self.target, 'metadata_by_type') else [],
        }
        
        #CODING: Count files by source
        for file_info in self.target.all_found_files.values():
            source = file_info['source']
            stats['by_source'][source] = stats['by_source'].get(source, 0) + 1
        
        return stats
    
    def generate_report(self):
        """Generate comprehensive file analysis report including metadata"""
        try:
            import json
            
            stats = self.get_statistics()
            
            report_file = self.files_dir / "file_analysis_report.txt"
            
            with open(report_file, 'w') as f:
                f.write("="*80 + "\n")
                f.write("FILE ANALYSIS REPORT\n")
                f.write("="*80 + "\n\n")
                
                f.write(f"Target: {self.ip}\n")
                f.write(f"Total Files: {stats['total_files']}\n")
                f.write(f"Total Size: {stats['total_size_mb']:.2f} MB\n")
                f.write(f"Files with Metadata: {stats['files_with_metadata']}\n\n")
                
                f.write("FILES BY EXTENSION:\n")
                for ext, count in sorted(stats['by_extension'].items(), key=lambda x: x[1], reverse=True):
                    f.write(f"  {ext}: {count} files\n")
                f.write("\n")
                
                f.write("FILES BY SOURCE:\n")
                for source, count in sorted(stats['by_source'].items()):
                    f.write(f"  {source}: {count} files\n")
                f.write("\n")
                
                if stats['interesting_keywords']:
                    f.write("INTERESTING KEYWORDS FOUND:\n")
                    for keyword, count in sorted(stats['interesting_keywords'].items(), key=lambda x: x[1], reverse=True):
                        f.write(f"  {keyword}: {count} files\n")
                        
                        for file_info in self.target.files_by_keywords[keyword][:5]:
                            f.write(f"    - {file_info['name']}\n")
                        
                        if len(self.target.files_by_keywords[keyword]) > 5:
                            f.write(f"    ... and {len(self.target.files_by_keywords[keyword]) - 5} more\n")
                    f.write("\n")
                
                if stats['metadata_fields']:
                    f.write("METADATA DISCOVERED:\n")
                    f.write(f"Found metadata in {stats['files_with_metadata']} files\n\n")
                    
                    users = [k for k in stats['metadata_fields'] if k.startswith('user:')]
                    software = [k for k in stats['metadata_fields'] if k.startswith('software:')]
                    
                    if users:
                        f.write("  Discovered Usernames:\n")
                        for user_key in users:
                            username = user_key.replace('user:', '')
                            file_count = len(self.target.metadata_by_type[user_key])
                            f.write(f"    - {username} ({file_count} files)\n")
                        f.write("\n")
                    
                    if software:
                        f.write("  Software Discovered:\n")
                        for sw_key in software:
                            sw_name = sw_key.replace('software:', '')
                            file_count = len(self.target.metadata_by_type[sw_key])
                            f.write(f"    - {sw_name} ({file_count} files)\n")
                        f.write("\n")
            
            #HACKER: Generate metadata JSON dump
            metadata_json = self.files_dir / "file_metadata.json"
            with open(metadata_json, 'w') as f:
                metadata_dump = self.target.files_with_metadata if hasattr(self.target, 'files_with_metadata') else {}
                json.dump(metadata_dump, f, indent=2, default=str)
            
            print(success(f"[FILE] Report generated: {report_file}"))
            print(success(f"[FILE] Metadata dump: {metadata_json}"))
            
            #HACKER: Print summary to console
            print(info("\n[FILE] File Analysis Summary:"))
            print(info(f"[FILE]   Total Files: {stats['total_files']}"))
            print(info(f"[FILE]   Total Size: {stats['total_size_mb']:.2f} MB"))
            print(info(f"[FILE]   Files with Metadata: {stats['files_with_metadata']}"))
            
            if stats['interesting_keywords']:
                print(vuln(f"[FILE]   Files with interesting keywords: {sum(stats['interesting_keywords'].values())}"))
            
            users = [k for k in stats['metadata_fields'] if k.startswith('user:')]
            if users:
                print(pwned(f"[FILE]   Usernames found in metadata: {len(users)}"))
                for user_key in users[:5]:
                    username = user_key.replace('user:', '')
                    print(info(f"[FILE]     - {username}"))
                if len(users) > 5:
                    print(info(f"[FILE]     ... and {len(users) - 5} more"))
            
        except Exception as e:
            print(error(f"[FILE] Failed to generate report: {e}"))
            import traceback
            traceback.print_exc()
    
    def analyze_all_files(self, show_console_output=True):
        """
        Perform comprehensive analysis on all imported files
        
        HACKER: This is the MAIN analysis method - call this after import_from_spider()
        It handles ALL the intelligence work:
        - Surfaces interesting keywords
        - Discovers usernames in metadata
        - Categorizes by file type
        - Identifies high-value targets
        - Shows size-based categories
        
        Args:
            show_console_output: Print analysis to console (default: True)
        
        Returns:
            Dictionary with analysis results
        """
        print("")
        print(info("="*60))
        print(info("[FILE] Performing comprehensive file analysis...".center(60)))
        print(info("="*60))
        
        #CODING: Get statistics about discovered files
        file_stats = self.get_statistics()
        
        analysis_results = {
            'interesting_keywords': {},
            'discovered_users': [],
            'high_value_files': [],
            'small_configs': [],
            'large_backups': [],
            'file_type_summary': {}
        }
        
        #================================================================
        # KEYWORD ANALYSIS
        #================================================================
        if show_console_output:
            print("")
            print(info("[FILE] Analyzing filenames for keywords..."))
        
        if file_stats['interesting_keywords']:
            if show_console_output:
                print(vuln("[FILE] Files with HIGH VALUE keywords:"))
            
            #CODING: Sort by number of files (most hits first)
            for keyword, count in sorted(file_stats['interesting_keywords'].items(), 
                                         key=lambda x: x[1], reverse=True):
                analysis_results['interesting_keywords'][keyword] = count
                
                if show_console_output:
                    print(vuln(f"[FILE]   - '{keyword}': {count} files"))
                    
                    #HACKER: Show first few files with this keyword
                    keyword_files = self.search_by_keyword(keyword)
                    for f in keyword_files[:3]:  # Show first 3
                        print(info(f"[FILE]       → {f['name']} ({f['size_mb']:.2f} MB)"))
                    
                    if len(keyword_files) > 3:
                        print(info(f"[FILE]       ... and {len(keyword_files) - 3} more"))
        else:
            if show_console_output:
                print(info("[FILE]   No keyword matches found"))
        
        #================================================================
        # USERNAME DISCOVERY FROM METADATA
        #================================================================
        if show_console_output:
            print("")
            print(info("[FILE] Extracting usernames from file metadata..."))
        
        #CODING: metadata_by_type is indexed like: {'user:jdoe': [file1, file2]}
        discovered_users = [
            key.replace('user:', '') 
            for key in file_stats['metadata_fields'] 
            if key.startswith('user:')
        ]
        
        analysis_results['discovered_users'] = discovered_users
        
        if discovered_users:
            if show_console_output:
                print(pwned(f"[FILE] Discovered {len(discovered_users)} usernames in file metadata!"))
                print(info("[FILE] These can be used for password spraying:"))
            
            for username in discovered_users[:10]:  # Show first 10
                #HACKER: Show which files this user created/modified
                user_files = self.search_by_metadata('user', username)
                
                if show_console_output:
                    print(pwned(f"[FILE]   - {username} ({len(user_files)} files)"))
                
                #CODING: Automatically add discovered usernames to target's user list
                self.target.add_user(username)
            
            if len(discovered_users) > 10 and show_console_output:
                print(info(f"[FILE]   ... and {len(discovered_users) - 10} more"))
            
            if show_console_output:
                print("")
                print(success("[FILE] Usernames added to target object for future attacks"))
        else:
            if show_console_output:
                print(info("[FILE] No usernames found in file metadata"))
        
        #================================================================
        # FILE TYPE CATEGORIZATION
        #================================================================
        if show_console_output:
            print("")
            print(info("[FILE] Categorizing files by type..."))
        
        #CODING: Show top 5 file types by count
        for ext, count in sorted(file_stats['by_extension'].items(), 
                                key=lambda x: x[1], reverse=True)[:5]:
            analysis_results['file_type_summary'][ext] = count
            if show_console_output:
                print(info(f"[FILE]   {ext}: {count} files"))
        
        #================================================================
        # HIGH-VALUE FILE TYPES
        #================================================================
        if show_console_output:
            print("")
            print(info("[FILE] Scanning for high-value file types..."))
        
        high_value_extensions = {
            '.ps1': 'PowerShell scripts (check for hardcoded creds)',
            '.bat': 'Batch scripts (often have passwords)',
            '.config': 'Configuration files (connection strings)',
            '.xml': 'Config files (may contain credentials)',
            '.ini': 'Settings files (check for passwords)',
            '.conf': 'Config files (database creds)',
            '.key': 'Private keys (SSH, API)',
            '.pem': 'Certificates/keys',
            '.kdbx': 'KeePass database (JACKPOT if found!)',
            '.rdp': 'RDP connection files (saved credentials)',
            '.ppk': 'PuTTY private keys'
        }
        
        found_high_value = False
        
        for ext, description in high_value_extensions.items():
            files = self.search_by_extension(ext)
            if files:
                found_high_value = True
                analysis_results['high_value_files'].extend(files)
                
                if show_console_output:
                    print(vuln(f"[FILE]   {ext}: {len(files)} files - {description}"))
                    
                    #HACKER: Show specific files
                    for f in files[:2]:
                        print(info(f"[FILE]     → {f['name']}"))
                    
                    if len(files) > 2:
                        print(info(f"[FILE]     ... and {len(files) - 2} more"))
        
        if not found_high_value and show_console_output:
            print(info("[FILE]   No high-value file types detected"))
        
        #================================================================
        # SMALL FILES (Configs/Scripts)
        #================================================================
        if show_console_output:
            print("")
            print(info("[FILE] Analyzing small files (<1MB) - likely configs/scripts..."))
        
        small_files = self.get_small_files(threshold_mb=1)
        
        #CODING: Filter to only show interesting small files
        interesting_small = [
            f for f in small_files 
            if f['extension'] in ['.conf', '.config', '.ini', '.xml', '.ps1', '.bat', '.sh', '.key', '.pem', '.txt', '.json', '.yaml', '.yml']
        ]
        
        analysis_results['small_configs'] = interesting_small
        
        if interesting_small:
            if show_console_output:
                print(vuln(f"[FILE] Found {len(interesting_small)} small config/script files:"))
                for f in interesting_small[:10]:
                    print(vuln(f"[FILE]   - {f['name']} ({f['size_mb']:.3f} MB) - {f['extension']}"))
                
                if len(interesting_small) > 10:
                    print(info(f"[FILE]   ... and {len(interesting_small) - 10} more"))
        else:
            if show_console_output:
                print(info("[FILE]   No interesting small files found"))
        
        #================================================================
        # LARGE FILES (Databases/Backups)
        #================================================================
        if show_console_output:
            print("")
            print(info("[FILE] Analyzing large files (>10MB) - potential databases/backups..."))
        
        large_files = self.get_large_files(threshold_mb=10)
        analysis_results['large_backups'] = large_files
        
        if large_files:
            if show_console_output:
                print(info(f"[FILE] Found {len(large_files)} large files:"))
                for f in large_files[:5]:
                    print(info(f"[FILE]   - {f['name']} ({f['size_mb']:.2f} MB)"))
                
                if len(large_files) > 5:
                    print(info(f"[FILE]   ... and {len(large_files) - 5} more"))
        else:
            if show_console_output:
                print(info("[FILE]   No large files found"))
        
        if show_console_output:
            print("")
            print(success("="*60))
            print(success("[FILE] File analysis complete!".center(60)))
            print(success("="*60))
        
        return analysis_results
    
    def get_analysis_summary(self):
        """
        Get a quick summary of file analysis
        
        HACKER: Call this to get key metrics without full console output
        Useful for reports or when you just want the numbers
        
        Returns:
            Dictionary with summary statistics
        """
        stats = self.get_statistics()
        
        return {
            'total_files': stats['total_files'],
            'total_size_mb': stats['total_size_mb'],
            'files_with_metadata': stats['files_with_metadata'],
            'interesting_keyword_count': sum(stats['interesting_keywords'].values()) if stats['interesting_keywords'] else 0,
            'unique_keywords': len(stats['interesting_keywords']) if stats['interesting_keywords'] else 0,
            'discovered_users': [k.replace('user:', '') for k in stats['metadata_fields'] if k.startswith('user:')],
            'user_count': len([k for k in stats['metadata_fields'] if k.startswith('user:')]),
            'high_value_file_count': len(self.search_by_extension('.ps1')) + 
                                    len(self.search_by_extension('.config')) +
                                    len(self.search_by_extension('.kdbx')),
        }
    
    def quick_wins(self):
        """
        Identify and report quick wins - easy targets for exploitation
        
        HACKER: This surfaces the LOW-HANGING FRUIT:
        - Files with 'password' in name
        - KeePass databases
        - Private keys
        - Config files with secrets already found
        
        Call this to get immediate actionable targets
        
        Returns:
            Dictionary categorizing quick win targets
        """
        print("")
        print(pwned("="*60))
        print(pwned("[FILE] QUICK WINS - Immediate Exploitation Targets".center(60)))
        print(pwned("="*60))
        
        quick_wins = {
            'password_files': [],
            'keepass_databases': [],
            'private_keys': [],
            'files_with_secrets': [],
            'rdp_configs': []
        }
        
        #HACKER: Files with 'password' in name
        password_files = self.search_by_keyword('password')
        quick_wins['password_files'] = password_files
        
        if password_files:
            print("")
            print(pwned(f"[FILE] Found {len(password_files)} files with 'password' in name:"))
            for f in password_files[:5]:
                print(vuln(f"[FILE]   → {f['name']} ({f['path']})"))
            if len(password_files) > 5:
                print(info(f"[FILE]   ... and {len(password_files) - 5} more"))
        
        #HACKER: KeePass databases
        keepass = self.search_by_extension('.kdbx')
        quick_wins['keepass_databases'] = keepass
        
        if keepass:
            print("")
            print(pwned(f"[FILE] Found {len(keepass)} KeePass databases:"))
            for f in keepass:
                print(vuln(f"[FILE]   → {f['name']} ({f['path']})"))
            print(info("[FILE] CRACK COMMAND:"))
            print(info(f"[FILE]   keepass2john {keepass[0]['path']} > keepass.hash"))
            print(info(f"[FILE]   john --wordlist=rockyou.txt keepass.hash"))
        
        #HACKER: Private keys
        keys = self.search_by_extension('.key') + self.search_by_extension('.pem') + self.search_by_extension('.ppk')
        quick_wins['private_keys'] = keys
        
        if keys:
            print("")
            print(pwned(f"[FILE] Found {len(keys)} private keys:"))
            for f in keys[:5]:
                print(vuln(f"[FILE]   → {f['name']} ({f['path']})"))
            if len(keys) > 5:
                print(info(f"[FILE]   ... and {len(keys) - 5} more"))
        
        #HACKER: RDP configs
        rdp = self.search_by_extension('.rdp')
        quick_wins['rdp_configs'] = rdp
        
        if rdp:
            print("")
            print(pwned(f"[FILE] Found {len(rdp)} RDP connection files:"))
            for f in rdp:
                print(vuln(f"[FILE]   → {f['name']} ({f['path']})"))
                print(info("[FILE]   Check for saved credentials inside!"))
        
        #HACKER: Files where we already found secrets
        files_with_secrets = []
        for file_path, file_info in self.target.all_found_files.items():
            secrets_file = Path(file_path).parent / f"{Path(file_path).name}.secrets.json"
            if secrets_file.exists():
                files_with_secrets.append(file_info)
        
        quick_wins['files_with_secrets'] = files_with_secrets
        
        if files_with_secrets:
            print("")
            print(pwned(f"[FILE] Found {len(files_with_secrets)} files with extracted secrets:"))
            for f in files_with_secrets[:5]:
                secrets_file = Path(f['path']).parent / f"{Path(f['path']).name}.secrets.json"
                print(vuln(f"[FILE]   → {f['name']}"))
                print(info(f"[FILE]     Secrets: {secrets_file}"))
            if len(files_with_secrets) > 5:
                print(info(f"[FILE]   ... and {len(files_with_secrets) - 5} more"))
        
        print("")
        print(pwned("="*60))
        
        return quick_wins
