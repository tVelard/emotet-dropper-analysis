typedef unsigned char   undefined;

typedef unsigned char    byte;
typedef unsigned int    dword;
typedef unsigned long long    GUID;
typedef pointer32 ImageBaseOffset32;

typedef unsigned char    uchar;
typedef unsigned int    uint;
typedef unsigned char    undefined1;
typedef unsigned int    undefined4;
typedef unsigned short    ushort;
typedef unsigned short    wchar16;
typedef unsigned short    word;
typedef union IMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryUnion IMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryUnion, *PIMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryUnion;

typedef struct IMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryStruct IMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryStruct, *PIMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryStruct;

struct IMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryStruct {
    dword OffsetToDirectory:31;
    dword DataIsDirectory:1;
};

union IMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryUnion {
    dword OffsetToData;
    struct IMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryStruct IMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryStruct;
};

typedef struct CLIENT_ID CLIENT_ID, *PCLIENT_ID;

struct CLIENT_ID {
    void *UniqueProcess;
    void *UniqueThread;
};

typedef struct IMAGE_DOS_HEADER IMAGE_DOS_HEADER, *PIMAGE_DOS_HEADER;

struct IMAGE_DOS_HEADER {
    char e_magic[2]; // Magic number
    word e_cblp; // Bytes of last page
    word e_cp; // Pages in file
    word e_crlc; // Relocations
    word e_cparhdr; // Size of header in paragraphs
    word e_minalloc; // Minimum extra paragraphs needed
    word e_maxalloc; // Maximum extra paragraphs needed
    word e_ss; // Initial (relative) SS value
    word e_sp; // Initial SP value
    word e_csum; // Checksum
    word e_ip; // Initial IP value
    word e_cs; // Initial (relative) CS value
    word e_lfarlc; // File address of relocation table
    word e_ovno; // Overlay number
    word e_res[4][4]; // Reserved words
    word e_oemid; // OEM identifier (for e_oeminfo)
    word e_oeminfo; // OEM information; e_oemid specific
    word e_res2[10][10]; // Reserved words
    dword e_lfanew; // File address of new exe header
    byte e_program[64]; // Actual DOS program
};

typedef struct IMAGE_OPTIONAL_HEADER32 IMAGE_OPTIONAL_HEADER32, *PIMAGE_OPTIONAL_HEADER32;

typedef struct IMAGE_DATA_DIRECTORY IMAGE_DATA_DIRECTORY, *PIMAGE_DATA_DIRECTORY;

struct IMAGE_OPTIONAL_HEADER32 {
    word Magic;
    byte MajorLinkerVersion;
    byte MinorLinkerVersion;
    dword SizeOfCode;
    dword SizeOfInitializedData;
    dword SizeOfUninitializedData;
    ImageBaseOffset32 AddressOfEntryPoint;
    ImageBaseOffset32 BaseOfCode;
    ImageBaseOffset32 BaseOfData;
    pointer32 ImageBase;
    dword SectionAlignment;
    dword FileAlignment;
    word MajorOperatingSystemVersion;
    word MinorOperatingSystemVersion;
    word MajorImageVersion;
    word MinorImageVersion;
    word MajorSubsystemVersion;
    word MinorSubsystemVersion;
    dword Win32VersionValue;
    dword SizeOfImage;
    dword SizeOfHeaders;
    dword CheckSum;
    word Subsystem;
    word DllCharacteristics;
    dword SizeOfStackReserve;
    dword SizeOfStackCommit;
    dword SizeOfHeapReserve;
    dword SizeOfHeapCommit;
    dword LoaderFlags;
    dword NumberOfRvaAndSizes;
    struct IMAGE_DATA_DIRECTORY DataDirectory[16];
};

struct IMAGE_DATA_DIRECTORY {
    ImageBaseOffset32 VirtualAddress;
    dword Size;
};

typedef struct Var Var, *PVar;

struct Var {
    word wLength;
    word wValueLength;
    word wType;
};

typedef struct IMAGE_RESOURCE_DIRECTORY_ENTRY_NameStruct IMAGE_RESOURCE_DIRECTORY_ENTRY_NameStruct, *PIMAGE_RESOURCE_DIRECTORY_ENTRY_NameStruct;

struct IMAGE_RESOURCE_DIRECTORY_ENTRY_NameStruct {
    dword NameOffset:31;
    dword NameIsString:1;
};

typedef struct IMAGE_BOUND_IMPORT_DESCRIPTOR_0 IMAGE_BOUND_IMPORT_DESCRIPTOR_0, *PIMAGE_BOUND_IMPORT_DESCRIPTOR_0;

struct IMAGE_BOUND_IMPORT_DESCRIPTOR_0 {
    dword TimeDateStamp;
    word OffsetModuleName;
    word NumberOfModuleForwarderRefs;
};

typedef struct IMAGE_FILE_HEADER IMAGE_FILE_HEADER, *PIMAGE_FILE_HEADER;

struct IMAGE_FILE_HEADER {
    word Machine; // 332
    word NumberOfSections;
    dword TimeDateStamp;
    dword PointerToSymbolTable;
    dword NumberOfSymbols;
    word SizeOfOptionalHeader;
    word Characteristics;
};

typedef struct IMAGE_NT_HEADERS32 IMAGE_NT_HEADERS32, *PIMAGE_NT_HEADERS32;

struct IMAGE_FILE_HEADER {
    word Machine; // 332
    word NumberOfSections;
    dword TimeDateStamp;
    dword PointerToSymbolTable;
    dword NumberOfSymbols;
    word SizeOfOptionalHeader;
    word Characteristics;
};

struct IMAGE_OPTIONAL_HEADER32 {
    word Magic;
    byte MajorLinkerVersion;
    byte MinorLinkerVersion;
    dword SizeOfCode;
    dword SizeOfInitializedData;
    dword SizeOfUninitializedData;
    ImageBaseOffset32 AddressOfEntryPoint;
    ImageBaseOffset32 BaseOfCode;
    ImageBaseOffset32 BaseOfData;
    pointer32 ImageBase;
    dword SectionAlignment;
    dword FileAlignment;
    word MajorOperatingSystemVersion;
    word MinorOperatingSystemVersion;
    word MajorImageVersion;
    word MinorImageVersion;
    word MajorSubsystemVersion;
    word MinorSubsystemVersion;
    dword Win32VersionValue;
    dword SizeOfImage;
    dword SizeOfHeaders;
    dword CheckSum;
    word Subsystem;
    word DllCharacteristics;
    dword SizeOfStackReserve;
    dword SizeOfStackCommit;
    dword SizeOfHeapReserve;
    dword SizeOfHeapCommit;
    dword LoaderFlags;
    dword NumberOfRvaAndSizes;
    struct IMAGE_DATA_DIRECTORY DataDirectory[16];
};

struct IMAGE_NT_HEADERS32 {
    char Signature[4];
    struct IMAGE_FILE_HEADER FileHeader;
    struct IMAGE_OPTIONAL_HEADER32 OptionalHeader;
};

typedef struct IMAGE_RESOURCE_DIR_STRING_U_10 IMAGE_RESOURCE_DIR_STRING_U_10, *PIMAGE_RESOURCE_DIR_STRING_U_10;

struct IMAGE_RESOURCE_DIR_STRING_U_10 {
    word Length;
    wchar16 NameString[5];
};

typedef struct StringFileInfo StringFileInfo, *PStringFileInfo;

struct StringFileInfo {
    word wLength;
    word wValueLength;
    word wType;
};

typedef struct IMAGE_RESOURCE_DIRECTORY_ENTRY IMAGE_RESOURCE_DIRECTORY_ENTRY, *PIMAGE_RESOURCE_DIRECTORY_ENTRY;

typedef union IMAGE_RESOURCE_DIRECTORY_ENTRY_NameUnion IMAGE_RESOURCE_DIRECTORY_ENTRY_NameUnion, *PIMAGE_RESOURCE_DIRECTORY_ENTRY_NameUnion;

union IMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryUnion {
    dword OffsetToData;
    struct IMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryStruct IMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryStruct;
};

struct IMAGE_RESOURCE_DIRECTORY_ENTRY_NameStruct {
    dword NameOffset:31;
    dword NameIsString:1;
};

union IMAGE_RESOURCE_DIRECTORY_ENTRY_NameUnion {
    struct IMAGE_RESOURCE_DIRECTORY_ENTRY_NameStruct IMAGE_RESOURCE_DIRECTORY_ENTRY_NameStruct;
    dword Name;
    word Id;
};

struct IMAGE_RESOURCE_DIRECTORY_ENTRY {
    union IMAGE_RESOURCE_DIRECTORY_ENTRY_NameUnion NameUnion;
    union IMAGE_RESOURCE_DIRECTORY_ENTRY_DirectoryUnion DirectoryUnion;
};

typedef struct StringTable StringTable, *PStringTable;

struct StringTable {
    word wLength;
    word wValueLength;
    word wType;
};

typedef struct IMAGE_SECTION_HEADER IMAGE_SECTION_HEADER, *PIMAGE_SECTION_HEADER;

typedef union Misc Misc, *PMisc;

typedef enum SectionFlags {
    IMAGE_SCN_TYPE_NO_PAD=8,
    IMAGE_SCN_RESERVED_0001=16,
    IMAGE_SCN_CNT_CODE=32,
    IMAGE_SCN_CNT_INITIALIZED_DATA=64,
    IMAGE_SCN_CNT_UNINITIALIZED_DATA=128,
    IMAGE_SCN_LNK_OTHER=256,
    IMAGE_SCN_LNK_INFO=512,
    IMAGE_SCN_RESERVED_0040=1024,
    IMAGE_SCN_LNK_REMOVE=2048,
    IMAGE_SCN_LNK_COMDAT=4096,
    IMAGE_SCN_GPREL=32768,
    IMAGE_SCN_MEM_16BIT=131072,
    IMAGE_SCN_MEM_PURGEABLE=131072,
    IMAGE_SCN_MEM_LOCKED=262144,
    IMAGE_SCN_MEM_PRELOAD=524288,
    IMAGE_SCN_ALIGN_1BYTES=1048576,
    IMAGE_SCN_ALIGN_2BYTES=2097152,
    IMAGE_SCN_ALIGN_4BYTES=3145728,
    IMAGE_SCN_ALIGN_8BYTES=4194304,
    IMAGE_SCN_ALIGN_16BYTES=5242880,
    IMAGE_SCN_ALIGN_32BYTES=6291456,
    IMAGE_SCN_ALIGN_64BYTES=7340032,
    IMAGE_SCN_ALIGN_128BYTES=8388608,
    IMAGE_SCN_ALIGN_256BYTES=9437184,
    IMAGE_SCN_ALIGN_512BYTES=10485760,
    IMAGE_SCN_ALIGN_1024BYTES=11534336,
    IMAGE_SCN_ALIGN_2048BYTES=12582912,
    IMAGE_SCN_ALIGN_4096BYTES=13631488,
    IMAGE_SCN_ALIGN_8192BYTES=14680064,
    IMAGE_SCN_LNK_NRELOC_OVFL=16777216,
    IMAGE_SCN_MEM_DISCARDABLE=33554432,
    IMAGE_SCN_MEM_NOT_CACHED=67108864,
    IMAGE_SCN_MEM_NOT_PAGED=134217728,
    IMAGE_SCN_MEM_SHARED=268435456,
    IMAGE_SCN_MEM_EXECUTE=536870912,
    IMAGE_SCN_MEM_READ=1073741824,
    IMAGE_SCN_MEM_WRITE=2147483648
} SectionFlags;

union Misc {
    dword PhysicalAddress;
    dword VirtualSize;
};

struct IMAGE_SECTION_HEADER {
    char Name[8];
    union Misc Misc;
    ImageBaseOffset32 VirtualAddress;
    dword SizeOfRawData;
    dword PointerToRawData;
    dword PointerToRelocations;
    dword PointerToLinenumbers;
    word NumberOfRelocations;
    word NumberOfLinenumbers;
    enum SectionFlags Characteristics;
};

typedef struct VS_VERSION_INFO VS_VERSION_INFO, *PVS_VERSION_INFO;

struct VS_VERSION_INFO {
    word StructLength;
    word ValueLength;
    word StructType;
    wchar16 Info[16];
    byte Padding[2];
    dword Signature;
    word StructVersion[2];
    word FileVersion[4];
    word ProductVersion[4];
    dword FileFlagsMask[2];
    dword FileFlags;
    dword FileOS;
    dword FileType;
    dword FileSubtype;
    dword FileTimestamp;
};

typedef struct IMAGE_RESOURCE_DATA_ENTRY IMAGE_RESOURCE_DATA_ENTRY, *PIMAGE_RESOURCE_DATA_ENTRY;

struct IMAGE_RESOURCE_DATA_ENTRY {
    dword OffsetToData;
    dword Size;
    dword CodePage;
    dword Reserved;
};

typedef struct VarFileInfo VarFileInfo, *PVarFileInfo;

struct VarFileInfo {
    word wLength;
    word wValueLength;
    word wType;
};

typedef struct IMAGE_RESOURCE_DIRECTORY IMAGE_RESOURCE_DIRECTORY, *PIMAGE_RESOURCE_DIRECTORY;

struct IMAGE_RESOURCE_DIRECTORY {
    dword Characteristics;
    dword TimeDateStamp;
    word MajorVersion;
    word MinorVersion;
    word NumberOfNamedEntries;
    word NumberOfIdEntries;
};

typedef struct StringInfo StringInfo, *PStringInfo;

struct StringInfo {
    word wLength;
    word wValueLength;
    word wType;
};



undefined DAT_00403a08;
undefined *DAT_00408530;
pointer PTR_s_USER32_004042f4;
void *ExceptionList;
undefined1 *DAT_00408080;
undefined DAT_00401168;
undefined LAB_00401226;
undefined DAT_00408058;
undefined DAT_00401178;
undefined DAT_00404410;
undefined LAB_00404ce5;
undefined DAT_00401188;
undefined DAT_00401198;
undefined DAT_00404480;
undefined LAB_00406743;
undefined DAT_004011e0;
undefined DAT_004011f0;
undefined LAB_004069f7;
undefined LAB_00406b8e;
undefined *PTR___vbaI4Str_00401108;
undefined DAT_00401200;
undefined DAT_00401210;
undefined DAT_00404610;
undefined DAT_00404624;
undefined DAT_00404634;
undefined4 DAT_00408538;

void __vbaChkstk(void)

{
                    // WARNING: Could not recover jumptable at 0x00401220. Too many branches
                    // WARNING: Treating indirect jump as call
  __vbaChkstk();
  return;
}



void DllFunctionCall(void)

{
                    // WARNING: Could not recover jumptable at 0x0040132e. Too many branches
                    // WARNING: Treating indirect jump as call
  DllFunctionCall();
  return;
}



void Ordinal_100(void)

{
                    // WARNING: Could not recover jumptable at 0x0040142a. Too many branches
                    // WARNING: Treating indirect jump as call
  Ordinal_100();
  return;
}



undefined4 entry(void)

{
  byte bVar1;
  char cVar2;
  byte *pbVar3;
  
  pbVar3 = (byte *)Ordinal_100(&DAT_00403a08);
  bVar1 = (byte)pbVar3;
  *pbVar3 = *pbVar3 + bVar1;
  *pbVar3 = *pbVar3 + bVar1;
  *pbVar3 = *pbVar3 + bVar1;
  *pbVar3 = *pbVar3 ^ bVar1;
  *pbVar3 = *pbVar3 + bVar1;
  pbVar3 = pbVar3 + 1;
  cVar2 = (char)pbVar3;
  *pbVar3 = *pbVar3 + cVar2;
  *pbVar3 = *pbVar3 + cVar2;
  *pbVar3 = *pbVar3 + cVar2;
  return CONCAT31((int3)((uint)pbVar3 >> 8),cVar2 + 'R');
}



void FUN_0040430c(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
  if (DAT_00408530 == (code *)0x0) {
    UNRECOVERED_JUMPTABLE = (code *)DllFunctionCall(&PTR_s_USER32_004042f4);
                    // WARNING: Could not recover jumptable at 0x00404323. Too many branches
                    // WARNING: Treating indirect jump as call
    (*UNRECOVERED_JUMPTABLE)();
    return;
  }
                    // WARNING: Could not recover jumptable at 0x00404315. Too many branches
                    // WARNING: Treating indirect jump as call
  (*DAT_00408530)();
  return;
}



void FUN_00404970(void)

{
  undefined1 uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  undefined1 auStack_46 [14];
  undefined4 local_38 [2];
  undefined4 *local_30;
  undefined4 local_28 [2];
  undefined *local_20;
  undefined4 local_18;
  void *pvStack_14;
  undefined1 *puStack_10;
  undefined1 *local_c;
  undefined *local_8;
  
  puStack_10 = &LAB_00401226;
  pvStack_14 = ExceptionList;
  local_c = auStack_46 + -0xe;
  local_8 = &DAT_00401168;
  local_18 = 0;
  local_28[0] = 0;
  local_38[0] = 0;
  ExceptionList = &pvStack_14;
  uVar1 = __vbaUI1I2();
  DAT_00408080[0x1a] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[0xb] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[0xc] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[0xd] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[0xe] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[0xf] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[1] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[2] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[3] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[4] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[5] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[6] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[7] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[8] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[9] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[10] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[0x10] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[0x11] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[0x12] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[0x13] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[0x14] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[0x15] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[0x16] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[0x17] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[0x18] = uVar1;
  uVar1 = __vbaUI1I2();
  DAT_00408080[0x19] = uVar1;
  uVar1 = __vbaUI1I2();
  *DAT_00408080 = uVar1;
  local_20 = &DAT_00408058;
  local_28[0] = 0x2011;
  __vbaStrVarCopy(local_28);
  __vbaStrMove();
  local_20 = DAT_00408080;
  local_28[0] = 0x4011;
  uVar2 = FUN_00404be0(local_28);
  local_30 = &local_18;
  local_38[0] = 0x4008;
  uVar3 = FUN_00404be0(local_38);
  uVar6 = 0;
  uVar5 = 0;
  uVar4 = 0;
  FUN_0040430c();
  __vbaSetSystemError(uVar2,uVar3,uVar4,uVar5,uVar6);
  return;
}



void __cdecl FUN_00404be0(undefined4 param_1)

{
  int iVar1;
  short sVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined1 auStack_42 [6];
  undefined1 *local_3c;
  undefined1 *local_38;
  undefined1 local_30 [12];
  undefined2 *local_24;
  void *pvStack_14;
  undefined1 *puStack_10;
  undefined1 *local_c;
  undefined *local_8;
  
  puStack_10 = &LAB_00401226;
  pvStack_14 = ExceptionList;
  local_c = auStack_42 + -0xe;
  local_8 = &DAT_00401178;
  sVar2 = 0;
  local_3c = (undefined1 *)0x0;
  ExceptionList = &pvStack_14;
  __vbaAryConstruct2(local_30,&DAT_00404410,2);
  *local_24 = 0x448b;
  local_24[1] = 0x424;
  local_24[2] = 0xc083;
  local_24[3] = 0x8b08;
  local_24[4] = 0x3100;
  local_24[5] = 0x3bc9;
  local_24[6] = 0x244c;
  local_24[7] = 0x7408;
  local_24[8] = 0x8b02;
  local_24[9] = 0xc300;
  local_24[10] = 0;
  local_24[0xb] = 0;
  local_24[0xc] = 0;
  iVar1 = Ordinal_563(param_1);
  if (iVar1 == 8) {
    sVar2 = -1;
  }
  iVar1 = Ordinal_563(param_1);
  if (iVar1 == 9) {
    sVar2 = -1;
  }
  uVar4 = 0;
  iVar1 = (int)sVar2;
  uVar3 = 0;
  local_3c = (undefined1 *)FUN_0040430c();
  __vbaSetSystemError(local_24,param_1,iVar1,uVar3,uVar4);
  local_38 = local_3c;
  local_3c = local_30;
  __vbaAryDestruct(0,&local_3c,&LAB_00404ce5);
  return;
}



void __cdecl FUN_00404d00(int param_1,undefined4 *param_2,undefined4 param_3,undefined4 param_4)

{
  undefined4 uVar1;
  undefined4 uVar2;
  uint uVar3;
  undefined4 uVar4;
  undefined1 auStack_52 [22];
  undefined4 local_3c [2];
  int local_34;
  undefined4 local_2c [2];
  undefined4 local_24;
  short *local_1c [2];
  void *pvStack_14;
  undefined1 *puStack_10;
  undefined1 *local_c;
  undefined *local_8;
  
  puStack_10 = &LAB_00401226;
  pvStack_14 = ExceptionList;
  local_c = auStack_52 + -0xe;
  local_8 = &DAT_00401188;
  local_1c[0] = (short *)0x0;
  local_3c[0] = 0;
  ExceptionList = &pvStack_14;
  **(undefined2 **)(param_1 + 0x44) = 0x8955;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 2) = 0xe8e5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 4) = 0x3a4;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 6) = 0;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 8) = 0xd7b5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 10) = 0x40a7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xc) = 0x585c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xe) = 0x8b2c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x10) = 0xd8b5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x12) = 0x40a7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x14) = 0x5b5c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x16) = 0x214d;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x18) = 0x15e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1a) = 0x10a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1c) = 0x4136;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1e) = 0x40cd;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x20) = 0x14c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x22) = 0x87a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x24) = 0x2558;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x26) = 0x50a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x28) = 0x15c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2a) = 0x2af1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2c) = 0x885c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2e) = 0x1742;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x30) = 0xfe36;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x32) = 0x905a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x34) = 0xf9df;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x36) = 0x35a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x38) = 0x8a93;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3a) = 0xc99a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3c) = 0x1503;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3e) = 0xc9fd;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x40) = 0xfddb;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x42) = 0x40aa;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x44) = 0x8a5c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x46) = 0x48e8;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x48) = 0x70d7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x4a) = 0x4199;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x4c) = 0x8892;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x4e) = 0xcb92;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x50) = 0x3512;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x52) = 0xf2c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x54) = 0x8858;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x56) = 0xc35c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x58) = 0x499d;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x5a) = 0xf2c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x5c) = 0x8250;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x5e) = 0x464;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x60) = 0x4ed5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x62) = 0xc3ad;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 100) = 0x119d;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x66) = 0xf2c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x68) = 0x804c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x6a) = 0x9064;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x6c) = 0x15c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x6e) = 0xc9a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x70) = 0x4513;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x72) = 0x704c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x74) = 0x15e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x76) = 0x19a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x78) = 0x4ed5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x7a) = 0xc38d;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x7c) = 0x1121;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x7e) = 0x35a4;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x80) = 0xe84c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x82) = 0x43b4;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x84) = 0x15c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x86) = 0xa8ff;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x88) = 0xac;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x8a) = 0x40a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x8c) = 0xd1a3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x8e) = 0x52c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x90) = 0x824c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x92) = 0x4cd8;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x94) = 0x745c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x96) = 0x24b5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x98) = 0x1cd7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x9a) = 0x4095;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x9c) = 0x15c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x9e) = 0x1b2e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xa0) = 0x8a4c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xa2) = 0x7cfe;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xa4) = 0x5cd5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xa6) = 0xcba9;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xa8) = 0x2913;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xaa) = 0x464c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xac) = 0x15e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xae) = 0x1aa5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xb0) = 0xc6b4;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xb2) = 0x40a4;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xb4) = 0xfe5c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xb6) = 0x48d2;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xb8) = 0x76a3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xba) = 0x2aa9;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xbc) = 0x6b5c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xbe) = 0x2aa5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xc0) = 0x6b58;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xc2) = 0x2aa5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xc4) = 0x6b5c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xc6) = 0xbfa5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 200) = 0x1129;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xca) = 0x355a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xcc) = 0xfe50;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xce) = 0xc375;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xd0) = 0xa4;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xd2) = 0xc5aa;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xd4) = 0xfe6c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xd6) = 0xbf5a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xd8) = 0x4ed7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xda) = 0xa9b1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xdc) = 0xb5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xde) = 0x40a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xe0) = 0xe906;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xe2) = 0x4133;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xe4) = 0x15c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xe6) = 0x375a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xe8) = 0x8a58;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xea) = 0x48ea;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xec) = 0x30a3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xee) = 0x905a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xf0) = 0x86d7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xf2) = 0x4f59;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xf4) = 0x15c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xf6) = 0xcf;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xf8) = 0x134;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xfa) = 0x4095;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xfc) = 0x8a5c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0xfe) = 0xc3aa;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x100) = 0x519d;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x102) = 0x2af4;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x104) = 0x885c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x106) = 0xc35e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x108) = 0x59f;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x10a) = 0xcbf6;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x10c) = 0x90b;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x10e) = 0x725a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x110) = 0xd1a3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x112) = 0xb826;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x114) = 0xe5c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x116) = 0x520;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x118) = 0x15d;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x11a) = 0xcba5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x11c) = 0x1513;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x11e) = 0xa84c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x120) = 0x15d;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x122) = 0x1aa5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x124) = 0x52b4;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x126) = 0x40a4;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x128) = 0x885c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x12a) = 0x58e2;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 300) = 0x136;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x12e) = 0x4f2e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x130) = 0x70a3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x132) = 0xbff1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x134) = 0x929;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x136) = 0x375a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x138) = 0x8a58;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x13a) = 0x48f2;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x13c) = 0x33a3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x13e) = 0x905a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x140) = 0xf9df;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x142) = 0x4fa5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x144) = 0x16d9;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x146) = 0x40a4;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x148) = 0x8a5c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x14a) = 0x26b2;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x14c) = 0x4bd7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x14e) = 0x26a3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x150) = 0x6715;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x152) = 0x2af4;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x154) = 0x8a5c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x156) = 0xc1b2;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x158) = 0xf99e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x15a) = 0x40a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x15c) = 0x675c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x15e) = 0x681e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x160) = 0x675c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x162) = 0xefaa;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x164) = 0x6785;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x166) = 0x9aa4;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x168) = 0x73a3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x16a) = 0xcbb5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x16c) = 0x1506;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x16e) = 0x1da6;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x170) = 0x5254;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x172) = 0x1a2e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x174) = 0x250;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x176) = 0x44fa;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x178) = 0x8a0f;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x17a) = 0x48f2;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x17c) = 0x33a3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x17e) = 0x175a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x180) = 0x8244;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x182) = 0x405d;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x184) = 0x8453;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x186) = 0x4073;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x188) = 0x15c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x18a) = 0x19c3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x18c) = 0x483a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x18e) = 0xc3c3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 400) = 0x1a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x192) = 0xfdd8;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x194) = 0x4ed7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x196) = 0x87b5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x198) = 0x65d;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x19a) = 0x41a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x19c) = 0x8a5c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x19e) = 0x54ea;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1a0) = 0x81b5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1a2) = 0x40a4;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1a4) = 0x5b5c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1a6) = 0x914d;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1a8) = 0x15c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1aa) = 0xbfa5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1ac) = 0x112b;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1ae) = 0x172e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1b0) = 0xfe54;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1b2) = 0x44d7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1b4) = 0xd1a3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1b6) = 0xb826;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1b8) = 0xe5c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1ba) = 0xe120;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1bc) = 0x15c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1be) = 0xcba5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1c0) = 0x191b;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1c2) = 0x40cf;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1c4) = 0x536;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1c6) = 0xbb2c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1c8) = 0xc2df;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1ca) = 0x13a1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1cc) = 0x5ed7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1ce) = 0xcbb5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1d0) = 0xa5d7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1d2) = 0x40a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1d4) = 0x825c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1d6) = 0x4864;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1d8) = 0x8a0d;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1da) = 0x48f2;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1dc) = 0x33a3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1de) = 0x905a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1e0) = 0xf9df;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1e2) = 0x35a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1e4) = 0x8a27;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1e6) = 0x50fa;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1e8) = 0xc2dd;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1ea) = 0x4015;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1ec) = 0x15c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1ee) = 0xf2e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1f0) = 0x8a58;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1f2) = 0x43b2;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 500) = 0x2916;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1f6) = 0x4b2c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1f8) = 0x4ed7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1fa) = 0xa9b1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1fc) = 0x61;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x1fe) = 0x40a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x200) = 0xe906;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x202) = 0x40d3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x204) = 0x15c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x206) = 0x375a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x208) = 0x8a4c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x20a) = 0x48f2;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x20c) = 0x73a3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x20e) = 0xbfa1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x210) = 0x828c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x212) = 0x405d;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x214) = 0x4b29;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x216) = 0xf2e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x218) = 0xe848;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x21a) = 0x4192;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x21c) = 0x15c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x21e) = 0xa8ff;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x220) = 0x104;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x222) = 0x40a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x224) = 0x136;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x226) = 0x172e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x228) = 0xfe54;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x22a) = 0x44d7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x22c) = 0xd1a3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x22e) = 0xb826;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x230) = 0x745c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x232) = 0xcb88;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x234) = 0x2913;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x236) = 0x44c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x238) = 0x15d;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x23a) = 0x1aa5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x23c) = 0x3ab4;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x23e) = 0x40a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x240) = 0x555c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x242) = 0x172e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x244) = 0xfe54;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x246) = 0xbf97;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x248) = 0x808c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x24a) = 0x6499;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x24c) = 0x5f;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x24e) = 0x40a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x250) = 0x8453;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x252) = 0xbd17;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x254) = 0xfea3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x256) = 0x172e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 600) = 0x8254;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x25a) = 0x4867;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x25c) = 0x3d7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x25e) = 0x836c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x260) = 0x4ed7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x262) = 0xa98d;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x264) = 0x5d;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x266) = 0x40a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x268) = 0xe906;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x26a) = 0x40ab;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x26c) = 0x15c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x26e) = 0x40cf;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x270) = 0x56d7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x272) = 0xbfad;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x274) = 0xfe6e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x276) = 0xa975;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x278) = 0xfcd0;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x27a) = 0xbf5a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x27c) = 0x1e2;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x27e) = 0xb5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x280) = 0xac5c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x282) = 0x7824;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x284) = 0x8a09;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x286) = 0xc349;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x288) = 0xf629;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x28a) = 0x3824;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x28c) = 0xed58;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x28e) = 0x16a9;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x290) = 0x74d1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x292) = 0x714b;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x294) = 0x57aa;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x296) = 0x16f3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x298) = 0x6908;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x29a) = 0x40a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x29c) = 0x158;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x29e) = 0x11f7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2a0) = 0xfe08;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2a2) = 0xc375;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2a4) = 0x1d98;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2a6) = 0xa866;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2a8) = 0xfc97;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2aa) = 0xbf5a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2ac) = 0x6437;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2ae) = 0x2ed7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2b0) = 0x6d39;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2b2) = 0x7296;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2b4) = 0xe95c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2b6) = 0xbd50;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2b8) = 0xfea3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2ba) = 0x32e6;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 700) = 0x6039;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2be) = 0x25d1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2c0) = 0x730c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2c2) = 0x23ca;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2c4) = 0x7239;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2c6) = 0x17d6;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2c8) = 0xe95c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2ca) = 0xbeb7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2cc) = 0xfea3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2ce) = 0x34eb;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2d0) = 0x6f09;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2d2) = 0x21c8;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2d4) = 0x572c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2d6) = 0x25cc;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2d8) = 0x4e2b;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2da) = 0x13c3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2dc) = 0x6239;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2de) = 0x29d1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2e0) = 0x6f33;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2e2) = 0xa8a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2e4) = 0xfc79;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2e6) = 0xbf5a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2e8) = 0x7532;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2ea) = 0x2cc1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2ec) = 0x130;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2ee) = 0x624d;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2f0) = 0xfea1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2f2) = 0xe5a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2f4) = 0x4028;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2f6) = 0x2cc9;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2f8) = 0x6233;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2fa) = 0x34c4;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2fc) = 0x5739;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x2fe) = 0x32cc;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x300) = 0x7428;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x302) = 0x2cc4;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x304) = 0x6411;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x306) = 0x2fc8;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x308) = 0x782e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x30a) = 0xa8a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x30c) = 0xff4f;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x30e) = 0xbf5a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x310) = 0x7512;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x312) = 0x32f2;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x314) = 0x7535;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x316) = 0x16c0;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x318) = 0x7335;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x31a) = 0x35d1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x31c) = 0x6d3d;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x31e) = 0x25e8;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 800) = 0x6e31;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x322) = 0x39d7;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x324) = 0xe95c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x326) = 0xbede;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x328) = 0xfea3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x32a) = 0x34eb;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x32c) = 0x641b;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x32e) = 0x3d1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x330) = 0x6f33;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x332) = 0x25d1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x334) = 0x7524;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x336) = 0x28f1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x338) = 0x642e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x33a) = 0x24c4;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x33c) = 0xe95c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x33e) = 0xbe1b;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x340) = 0xfea3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x342) = 0x34eb;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x344) = 0x640f;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x346) = 0x3d1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x348) = 0x6f33;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x34a) = 0x25d1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x34c) = 0x7524;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x34e) = 0x28f1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x350) = 0x642e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x352) = 0x24c4;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x354) = 0xe95c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x356) = 0xbe61;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x358) = 0xfea3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x35a) = 0x34eb;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x35c) = 0x640e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x35e) = 0x35d6;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x360) = 0x6431;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x362) = 0x28f1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x364) = 0x642e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x366) = 0x24c4;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x368) = 0xe95c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x36a) = 0xbe5f;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x36c) = 0xfea3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x36e) = 0x25f1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x370) = 0x6c2e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x372) = 0x2ecc;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x374) = 0x753d;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x376) = 0x10c0;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x378) = 0x6e2e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x37a) = 0x25c6;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x37c) = 0x722f;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x37e) = 0xa8a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x380) = 0xffeb;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x382) = 0xbf5a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 900) = 0x641b;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x386) = 0x5d1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x388) = 0x6824;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x38a) = 0x3d1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x38c) = 0x6533;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x38e) = 0x10c0;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x390) = 0x6e2e;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x392) = 0x25c6;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x394) = 0x722f;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x396) = 0xa8a5;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x398) = 0xfdb6;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x39a) = 0xbf5a;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x39c) = 0x641b;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x39e) = 0x3d1;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3a0) = 0x6c33;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3a2) = 0x21c8;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3a4) = 0x6532;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3a6) = 0x29e9;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3a8) = 0x6432;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3aa) = 0x40f2;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3ac) = 0x9090;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3ae) = 0x9090;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3b0) = 0x5cbe;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3b2) = 0xa501;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3b4) = 0x8b40;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3b6) = 0x243c;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3b8) = 0xa4b8;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3ba) = 3;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3bc) = 0x8300;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3be) = 0x4e8;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3c0) = 0x3731;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3c2) = 0xc783;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3c4) = 0x8504;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3c6) = 0x75c0;
  *(undefined2 *)(*(int *)(param_1 + 0x44) + 0x3c8) = 0xc3f4;
  local_24 = *(undefined4 *)(param_1 + 0x44);
  local_2c[0] = 0x4002;
  uVar1 = FUN_00404be0(local_2c);
  __vbaAryLock(local_1c,*param_2);
  if ((local_1c[0] == (short *)0x0) || (*local_1c[0] != 1)) {
    uVar3 = __vbaGenerateBoundsError();
  }
  else {
    uVar3 = -*(int *)(local_1c[0] + 10);
    if (*(uint *)(local_1c[0] + 8) <= uVar3) {
      __vbaGenerateBoundsError();
    }
  }
  local_34 = *(int *)(local_1c[0] + 6) + uVar3;
  local_3c[0] = 0x4011;
  uVar2 = FUN_00404be0(local_3c);
  __vbaAryUnlock(local_1c);
  uVar4 = 0;
  FUN_0040430c();
  __vbaSetSystemError(uVar1,uVar2,param_3,param_4,uVar4);
  return;
}



void __cdecl FUN_004063c0(int *param_1)

{
  int iVar1;
  short **local_94;
  int *local_90;
  uint local_8c;
  undefined4 *local_88;
  undefined4 *local_84;
  short **ppsStack_80;
  int *local_7c;
  undefined *puStack_78;
  short ***local_74;
  int *local_70;
  undefined4 *puStack_6c;
  undefined4 *puStack_68;
  short ***pppsStack_64;
  undefined4 local_60;
  undefined4 uStack_5c;
  undefined4 *local_58;
  undefined4 uStack_54;
  undefined4 local_50;
  undefined4 local_4c;
  short *local_48;
  undefined4 local_44;
  undefined4 local_40;
  undefined4 local_3c;
  undefined4 local_38;
  undefined4 uStack_34;
  undefined4 uStack_24;
  undefined1 *puStack_20;
  undefined1 *local_1c;
  undefined *local_18;
  undefined4 local_14;
  undefined4 local_10;
  undefined4 local_8;
  
  puStack_20 = &LAB_00401226;
  uStack_24 = ExceptionList;
  ExceptionList = &uStack_24;
  __vbaChkstk();
  local_1c = (undefined1 *)((int)register0x00000010 + -0x30);
  local_18 = &DAT_00401198;
  local_14 = 0;
  local_10 = 0;
  uStack_34 = param_1;
  local_38 = 0x40640a;
  (**(code **)(*param_1 + 4))();
  local_8 = 2;
  local_38 = 0xffffffff;
  local_3c = 0x406420;
  __vbaOnError();
  local_8 = 3;
  local_3c = 0x40642c;
  FUN_00404970();
  local_3c = 0x406437;
  local_3c = __vbaStrMove();
  local_40 = 0xd;
  local_44 = 0xffffffff;
  local_48 = (short *)0x120;
  local_4c = 0x406447;
  __vbaFileOpen();
  local_4c = 0x406450;
  __vbaFreeStr();
  local_8 = 4;
  local_4c = 0xd;
  local_50 = 0x40645f;
  local_50 = Ordinal_570();
  uStack_54 = 0x406466;
  Ordinal_525();
  uStack_54 = 0x406471;
  __vbaStrMove();
  local_8 = 5;
  uStack_54 = 0xd;
  local_58 = &local_44;
  uStack_5c = 0;
  local_60 = 0x406486;
  __vbaGet3();
  local_8 = 6;
  local_60 = 0xd;
  pppsStack_64 = (short ***)0x406495;
  __vbaFileClose();
  local_8 = 7;
  pppsStack_64 = (short ***)0x4064aa;
  __vbaStrCopy();
  pppsStack_64 = &local_94;
  puStack_68 = &local_4c;
  puStack_6c = &local_44;
  local_70 = param_1;
  local_74 = (short ***)0x4064c8;
  local_8c = (**(code **)(*param_1 + 0x6fc))();
  if ((int)local_8c < 0) {
    local_74 = (short ***)0x6fc;
    puStack_78 = &DAT_00404480;
    local_7c = param_1;
    local_84 = (undefined4 *)0x4064f2;
    ppsStack_80 = (short **)local_8c;
    __vbaHresultCheckObj();
  }
  local_74 = &local_94;
  puStack_78 = (undefined *)((int)register0x00000010 + -0x28);
  local_7c = (int *)0x406515;
  __vbaAryMove();
  local_7c = (int *)0x40651e;
  __vbaFreeStr();
  local_8 = 8;
  local_7c = (int *)0x406533;
  __vbaStrCopy();
  ppsStack_80 = &local_48;
  local_84 = (undefined4 *)0x406541;
  __vbaAryLock();
  if ((local_48 == (short *)0x0) || (*local_48 != 1)) {
    local_84 = (undefined4 *)0x40659e;
    iVar1 = __vbaGenerateBoundsError();
  }
  else {
    local_8c = 1 - *(int *)(local_48 + 10);
    if (*(uint *)(local_48 + 8) <= local_8c) {
      local_84 = (undefined4 *)0x406581;
      __vbaGenerateBoundsError();
    }
    iVar1 = local_8c << 2;
  }
  local_84 = &local_50;
  local_88 = &local_4c;
  local_8c = *(int *)(local_48 + 6) + iVar1;
  local_90 = param_1;
  local_94 = (short **)0x4065c8;
  local_90 = (int *)(**(code **)(*param_1 + 0x700))();
  if ((int)local_90 < 0) {
    local_94 = (short **)0x700;
    __vbaHresultCheckObj(local_90,param_1,&DAT_00404480);
  }
  local_94 = &local_48;
  __vbaAryUnlock();
  local_58 = (undefined4 *)local_50;
  local_50 = 0;
  local_60 = 8;
  Ordinal_717(&local_70,&local_60,0x80,0);
  __vbaVar2Vec(&local_74,&local_70);
  __vbaAryMove(&local_3c,&local_74);
  __vbaFreeStr();
  __vbaFreeVarList(2,&local_60,&local_70);
  local_8 = 9;
  (**(code **)(*param_1 + 0x708))(param_1,&local_3c,0,0,&local_88);
  local_7c = local_88;
  local_84 = (undefined4 *)0x3;
  __vbaVarMove();
  __vbaAryDestruct(0,&local_94,&LAB_00406743);
  __vbaAryDestruct(0,(int)register0x00000010 + -0x28);
  __vbaFreeVar();
  __vbaAryDestruct(0,&local_3c);
  __vbaFreeStr();
  __vbaFreeStr();
  return;
}



void __cdecl FUN_00406770(int *param_1,int *param_2,int *param_3)

{
  int iVar1;
  int iVar2;
  undefined4 *unaff_EBX;
  undefined4 *unaff_ESI;
  int iVar3;
  int *unaff_EDI;
  int iVar4;
  bool bVar5;
  int iStack_ec;
  int iStack_e8;
  int iStack_e4;
  uint uStack_e0;
  undefined4 auStack_d0 [2];
  undefined4 **ppuStack_c8;
  undefined4 uStack_c0;
  undefined4 auStack_bc [2];
  undefined4 uStack_b4;
  undefined4 uStack_b0;
  undefined4 *puStack_ac;
  short **ppsStack_a8;
  short **ppsStack_a4;
  short **ppsStack_a0;
  short **ppsStack_9c;
  undefined4 *puStack_98;
  short **ppsStack_94;
  undefined4 *puStack_90;
  int *piStack_8c;
  undefined4 *puStack_7c;
  undefined4 local_60 [2];
  int *local_58;
  short *local_50 [4];
  undefined4 local_40 [2];
  int local_38;
  undefined4 local_30;
  undefined4 local_2c [4];
  short *local_1c;
  void *pvStack_18;
  undefined1 *puStack_14;
  undefined1 *local_10;
  undefined *local_c;
  undefined4 local_8;
  
  puStack_14 = &LAB_00401226;
  pvStack_18 = ExceptionList;
  local_10 = (undefined1 *)(local_60 + -10);
  local_c = &DAT_004011e0;
  local_8 = 0;
  piStack_8c = param_1;
  puStack_90 = (undefined4 *)0x4067a7;
  ExceptionList = &pvStack_18;
  (**(code **)(*param_1 + 4))();
  puStack_90 = (undefined4 *)0x0;
  ppsStack_94 = (short **)0x0;
  puStack_98 = (undefined4 *)0x1;
  ppsStack_a0 = &local_1c;
  ppsStack_9c = (short **)0x8;
  ppsStack_a4 = (short **)0x4;
  ppsStack_a8 = (short **)0x180;
  local_1c = (short *)0x0;
  iVar4 = 0;
  local_2c[0] = 0;
  local_30 = 0;
  local_40[0] = 0;
  local_50[0] = (short *)0x0;
  local_60[0] = 0;
  puStack_ac = (undefined4 *)0x4067d2;
  __vbaRedim();
  iVar3 = 1;
  do {
    ppsStack_94 = (short **)*param_2;
    puStack_98 = (undefined4 *)*param_3;
    ppsStack_9c = (short **)0x0;
    ppsStack_a0 = (short **)0x4067f0;
    puStack_90 = (undefined4 *)iVar3;
    iVar1 = __vbaInStr();
    if (iVar1 == 0) {
      puStack_90 = (undefined4 *)*param_2;
      ppsStack_94 = (short **)0x4068e9;
      iVar1 = __vbaLenBstr();
      if (iVar3 != iVar1) {
        ppsStack_94 = (short **)local_40;
        ppsStack_9c = (short **)local_60;
        ppsStack_a0 = local_50;
        local_38 = -0x7ffdfffc;
        local_40[0] = 10;
        local_58 = param_2;
        local_60[0] = 0x4008;
        ppsStack_a4 = (short **)0x40691c;
        puStack_98 = (undefined4 *)iVar3;
        Ordinal_632();
        if ((local_1c == (short *)0x0) || (*local_1c != 1)) {
          ppsStack_a4 = (short **)0x406948;
          __vbaGenerateBoundsError();
        }
        else if (*(uint *)(local_1c + 8) <= (uint)(iVar4 - *(int *)(local_1c + 10))) {
          ppsStack_a4 = (short **)0x40693d;
          __vbaGenerateBoundsError();
        }
        ppsStack_a4 = local_50;
        ppsStack_a8 = (short **)0x406954;
        __vbaStrVarMove();
        ppsStack_a8 = (short **)0x40695f;
        __vbaStrMove();
        ppsStack_a8 = (short **)0x40696f;
        __vbaStrCopy();
        ppsStack_a8 = (short **)0x406978;
        __vbaFreeStr();
        ppsStack_a8 = local_50;
        puStack_ac = local_40;
        uStack_b0 = 2;
        uStack_b4 = 0x406988;
        __vbaFreeVarList();
      }
      ppsStack_94 = (short **)0x0;
      ppsStack_9c = (short **)0x1;
      ppsStack_a4 = &local_1c;
      ppsStack_a0 = (short **)0x8;
      ppsStack_a8 = (short **)0x4;
      puStack_ac = (undefined4 *)0x180;
      uStack_b0 = 0x4069a3;
      puStack_98 = (undefined4 *)iVar4;
      __vbaRedimPreserve();
      ppsStack_94 = &local_1c;
      puStack_98 = local_2c;
      ppsStack_9c = (short **)0x4069b4;
      __vbaAryMove();
      ppsStack_9c = (short **)&LAB_004069f7;
      ppsStack_a0 = &local_1c;
      ppsStack_a4 = (short **)0x0;
      ppsStack_a8 = (short **)0x4069f6;
      __vbaAryDestruct();
      return;
    }
    puStack_90 = local_40;
    if (SBORROW4(iVar1,iVar3)) break;
    local_58 = param_2;
    puStack_98 = local_60;
    ppsStack_9c = local_50;
    local_40[0] = 3;
    local_60[0] = 0x4008;
    ppsStack_a0 = (short **)0x40682e;
    ppsStack_94 = (short **)iVar3;
    local_38 = iVar1 - iVar3;
    Ordinal_632();
    if ((local_1c == (short *)0x0) || (*local_1c != 1)) {
      ppsStack_a0 = (short **)0x40685a;
      iVar3 = __vbaGenerateBoundsError();
    }
    else {
      iVar3 = *(int *)(local_1c + 10);
      if (*(uint *)(local_1c + 8) <= (uint)(iVar4 - iVar3)) {
        ppsStack_a0 = (short **)0x40684f;
        __vbaGenerateBoundsError();
      }
      iVar3 = (iVar4 - iVar3) * 4;
    }
    ppsStack_a0 = local_50;
    ppsStack_a4 = (short **)0x406866;
    __vbaStrVarMove();
    ppsStack_a4 = (short **)0x406871;
    __vbaStrMove();
    ppsStack_a4 = (short **)0x406881;
    __vbaStrCopy();
    ppsStack_a4 = (short **)0x40688a;
    __vbaFreeStr();
    ppsStack_a4 = local_50;
    ppsStack_a8 = (short **)local_40;
    puStack_ac = (undefined4 *)0x2;
    uStack_b0 = 0x40689a;
    __vbaFreeVarList();
    bVar5 = SCARRY4(iVar4,1);
    iVar4 = iVar4 + 1;
    piStack_8c = (int *)0x0;
    if (bVar5) break;
    ppsStack_94 = (short **)0x1;
    ppsStack_9c = &local_1c;
    puStack_98 = (undefined4 *)0x8;
    ppsStack_a0 = (short **)0x4;
    ppsStack_a4 = (short **)0x180;
    ppsStack_a8 = (short **)0x4068bb;
    puStack_90 = (undefined4 *)iVar4;
    __vbaRedimPreserve();
    unaff_EBX = (undefined4 *)*param_3;
    unaff_ESI = (undefined4 *)0x4068ca;
    iVar2 = __vbaLenBstr();
    iVar3 = iVar2 + iVar1;
  } while (!SCARRY4(iVar2,iVar1));
  puStack_90 = (undefined4 *)0x406a24;
  __vbaErrorOverflow();
  ppsStack_a0 = (short **)&LAB_00401226;
  ppsStack_a4 = ExceptionList;
  ppsStack_9c = (short **)&iStack_ec;
  puStack_98 = (undefined4 *)&DAT_004011f0;
  ppsStack_94 = (short **)0x0;
  ExceptionList = &ppsStack_a4;
  iStack_ec = iVar4;
  iStack_e8 = iVar3;
  iStack_e4 = iVar1;
  puStack_90 = local_2c + 10;
  (**(code **)(*unaff_EDI + 4))(unaff_EDI);
  ppsStack_a8 = (short **)0x0;
  puStack_ac = (undefined4 *)0x0;
  auStack_bc[0] = 0;
  uStack_c0 = 0;
  auStack_d0[0] = 0;
  *puStack_7c = 0;
  iVar3 = __vbaLenBstr(*unaff_EBX);
  uStack_e0 = (uint)(iVar3 != 0);
  iVar3 = __vbaLenBstr(*unaff_ESI);
  if ((iVar3 != 0 & uStack_e0) != 0) {
    auStack_d0[0] = 0x4008;
    ppuStack_c8 = (undefined4 **)unaff_ESI;
    Ordinal_717(auStack_bc,auStack_d0,0x80,0);
    __vbaVar2Vec(&uStack_c0,auStack_bc);
    __vbaAryMove(&puStack_ac,&uStack_c0);
    __vbaFreeVar();
    iVar3 = (**(code **)(*unaff_EDI + 0x704))(unaff_EDI,&puStack_ac,*unaff_EBX);
    if (iVar3 < 0) {
      __vbaHresultCheckObj(iVar3,unaff_EDI,&DAT_00404480,0x704);
    }
    ppuStack_c8 = &puStack_ac;
    auStack_d0[0] = 0x6011;
    Ordinal_717(auStack_bc,auStack_d0,0x40,0);
    __vbaStrVarMove(auStack_bc);
    __vbaStrMove();
    __vbaFreeVar();
  }
  __vbaAryDestruct(0,&puStack_ac,&LAB_00406b8e);
  return;
}



void __cdecl FUN_00406a30(int *param_1,undefined4 *param_2,undefined4 *param_3,undefined4 *param_4)

{
  int iVar1;
  int iVar2;
  undefined1 auStack_52 [14];
  undefined4 local_44 [2];
  undefined4 *local_3c;
  undefined4 local_34;
  undefined4 local_30 [4];
  undefined4 local_20;
  undefined4 local_1c;
  void *pvStack_18;
  undefined1 *puStack_14;
  undefined1 *local_10;
  undefined *local_c;
  undefined4 local_8;
  
  puStack_14 = &LAB_00401226;
  pvStack_18 = ExceptionList;
  local_10 = auStack_52 + -0xe;
  local_c = &DAT_004011f0;
  local_8 = 0;
  ExceptionList = &pvStack_18;
  (**(code **)(*param_1 + 4))(param_1);
  local_1c = 0;
  local_20 = 0;
  local_30[0] = 0;
  local_34 = 0;
  local_44[0] = 0;
  *param_4 = 0;
  iVar1 = __vbaLenBstr(*param_3);
  iVar2 = __vbaLenBstr(*param_2);
  if (iVar2 != 0 && iVar1 != 0) {
    local_3c = param_2;
    local_44[0] = 0x4008;
    Ordinal_717(local_30,local_44,0x80,0);
    __vbaVar2Vec(&local_34,local_30);
    __vbaAryMove(&local_20,&local_34);
    __vbaFreeVar();
    iVar1 = (**(code **)(*param_1 + 0x704))(param_1,&local_20,*param_3);
    if (iVar1 < 0) {
      __vbaHresultCheckObj(iVar1,param_1,&DAT_00404480,0x704);
    }
    local_3c = &local_20;
    local_44[0] = 0x6011;
    Ordinal_717(local_30,local_44,0x40,0);
    __vbaStrVarMove(local_30);
    __vbaStrMove();
    __vbaFreeVar();
  }
  __vbaAryDestruct(0,&local_20,&LAB_00406b8e);
  return;
}



void __cdecl FUN_00406bc0(int *param_1,int *param_2)

{
  short *psVar1;
  int *piVar2;
  undefined1 uVar3;
  int iVar4;
  int iVar5;
  code *pcVar6;
  undefined4 uVar7;
  code *pcVar8;
  int *piVar9;
  int *piStack_ec;
  code *pcStack_e8;
  int iStack_e4;
  int iStack_e0;
  undefined4 uStack_cc;
  void *pvStack_c8;
  undefined1 *puStack_c4;
  undefined1 *puStack_c0;
  undefined *puStack_bc;
  undefined4 *puStack_b8;
  wchar_t *pwStack_b4;
  undefined *puStack_b0;
  int *piStack_ac;
  int iStack_a8;
  undefined4 uStack_a4;
  int iStack_a0;
  undefined4 uStack_9c;
  wchar_t *pwStack_98;
  int *piStack_94;
  uint local_84;
  undefined4 local_4c [2];
  undefined4 local_44;
  undefined4 local_3c;
  undefined4 local_38;
  undefined1 local_34;
  int local_30;
  code *local_2c;
  int local_28;
  undefined1 local_20;
  uint local_1c;
  void *pvStack_18;
  undefined1 *puStack_14;
  undefined1 *local_10;
  undefined *local_c;
  undefined4 local_8;
  
  puStack_14 = &LAB_00401226;
  pvStack_18 = ExceptionList;
  local_10 = (undefined1 *)(local_4c + -0x11);
  local_c = &DAT_00401200;
  local_8 = 0;
  piStack_94 = param_1;
  pwStack_98 = (wchar_t *)0x406bf7;
  ExceptionList = &pvStack_18;
  (**(code **)(*param_1 + 4))();
  local_38 = 0;
  local_3c = 0;
  local_4c[0] = 0;
  pwStack_98 = (wchar_t *)0x406c0c;
  __vbaStrCopy();
  pcVar8 = __vbaI4Str_exref;
  pwStack_98 = L"&HFF";
  uStack_9c = 0x406c19;
  __vbaI4Str();
  uStack_9c = 0x406c21;
  local_20 = __vbaUI1I4();
  uStack_9c = local_38;
  iStack_a0 = 0x406c2e;
  iVar4 = __vbaLenBstr();
  iStack_a0 = *param_2;
  uStack_a4 = 1;
  iStack_a8 = 0x406c41;
  local_30 = iVar4;
  local_2c = (code *)__vbaLbound();
  iStack_a8 = *param_2;
  piStack_ac = (int *)0x1;
  puStack_b0 = (undefined *)0x406c4f;
  local_1c = __vbaUbound();
  puStack_b0 = &DAT_00404610;
  pwStack_b4 = (wchar_t *)0x406c59;
  local_28 = __vbaI4Str();
  while( true ) {
    if (iVar4 < local_28) {
      pwStack_b4 = L"䖋倈ࢋ凿謈ﱅ䶋忬摞ඉ";
      puStack_b8 = (undefined4 *)0x406dcf;
      __vbaFreeStr();
      return;
    }
    pwStack_b4 = L"1";
    puStack_b8 = (undefined4 *)0x406c6c;
    local_44 = (*pcVar8)();
    puStack_b8 = local_4c;
    puStack_bc = (undefined *)local_28;
    puStack_c0 = (undefined1 *)local_38;
    local_4c[0] = 3;
    puStack_c4 = (undefined1 *)0x406c88;
    Ordinal_631();
    puStack_c4 = (undefined1 *)0x406c93;
    puStack_c4 = (undefined1 *)__vbaStrMove();
    pvStack_c8 = (void *)0x406c9a;
    Ordinal_516();
    pvStack_c8 = (void *)0x406caa;
    local_34 = __vbaUI1I2();
    pvStack_c8 = (void *)0x406cb6;
    __vbaFreeStr();
    pvStack_c8 = (void *)0x406cbf;
    __vbaFreeVar();
    for (pcVar8 = local_2c; (int)(iVar4 >> 0x1f ^ (uint)pcVar8) <= (int)(iVar4 >> 0x1f ^ local_1c);
        pcVar8 = pcVar8 + local_30) {
      psVar1 = (short *)*param_2;
      if ((psVar1 == (short *)0x0) || (*psVar1 != 1)) {
        pwStack_b4 = 
        L"䖉讄蔇瓀星㢃甁謙ᑐ䢋謐⯞㯚狙＆琕䀐褀聝৫ᗿၴ@䖉梀䘀@ᗿᄈ@ឋ嶋讄诈ూ툳츣ᒊ謘큅Ｅ"
        ;
        __vbaGenerateBoundsError();
      }
      else if (*(uint *)(psVar1 + 8) <= (uint)((int)pcVar8 - *(int *)(psVar1 + 10))) {
        pwStack_b4 = (wchar_t *)0x406cf8;
        __vbaGenerateBoundsError();
      }
      psVar1 = (short *)*param_2;
      if ((psVar1 == (short *)0x0) || (*psVar1 != 1)) {
        pwStack_b4 = L"䖉梀䘀@ᗿᄈ@ឋ嶋讄诈ూ툳츣ᒊ謘큅Ｅ";
        local_84 = __vbaGenerateBoundsError();
      }
      else {
        local_84 = (int)pcVar8 - *(int *)(psVar1 + 10);
        if (*(uint *)(psVar1 + 8) <= local_84) {
          pwStack_b4 = L"嶉\xeb80）琕䀐褀聅h䁆＀ࠕ䀑謀謗葝좋䊋㌌⏒諎᠔䖋◐ÿ";
          __vbaGenerateBoundsError();
        }
      }
      pwStack_b4 = L"&HFF";
      puStack_b8 = (undefined4 *)0x406d3f;
      __vbaI4Str();
      puStack_b8 = (undefined4 *)0x406d62;
      uVar3 = __vbaUI1I4();
      *(undefined1 *)(*(int *)(*param_2 + 0xc) + local_84) = uVar3;
      iVar4 = local_30;
      if (SCARRY4(local_30,(int)pcVar8)) goto LAB_00406def;
    }
    pwStack_b4 = L"1";
    puStack_b8 = (undefined4 *)0x406d88;
    iVar5 = __vbaI4Str();
    pcVar6 = local_2c + iVar5;
    pcVar8 = __vbaI4Str_exref;
    if (SCARRY4(iVar5,(int)local_2c)) break;
    local_2c = pcVar6;
    if (SCARRY4(local_28,1)) break;
    local_28 = local_28 + 1;
  }
LAB_00406def:
  pwStack_b4 = L"邐邐邐邐邐喐\xec8b\xec83栌ሦ@ꅤ";
  __vbaErrorOverflow();
  puStack_c4 = &LAB_00401226;
  pvStack_c8 = ExceptionList;
  puStack_c0 = (undefined1 *)&piStack_ec;
  piStack_ec = param_2;
  puStack_bc = &DAT_00401210;
  puStack_b8 = (undefined4 *)((uint)piStack_ac & 1);
  piVar9 = (int *)((uint)piStack_ac & 0xfffffffe);
  ExceptionList = &pvStack_c8;
  pcStack_e8 = pcVar8;
  iStack_e4 = iVar4;
  pwStack_b4 = (wchar_t *)(local_4c + 0x12);
  piStack_ac = piVar9;
  (**(code **)(*piVar9 + 4))(piVar9);
  uStack_cc = 0;
  iVar4 = (**(code **)(*piVar9 + 0x6f8))(piVar9);
  if (iVar4 < 0) {
    __vbaHresultCheckObj(iVar4,piVar9,&DAT_00404480,0x6f8);
  }
  if (DAT_00408538 == (int *)0x0) {
    __vbaNew2(&DAT_00404634,&DAT_00408538);
  }
  piVar2 = DAT_00408538;
  iStack_e0 = *DAT_00408538;
  uVar7 = __vbaObjSetAddref(&uStack_cc,piVar9);
  iVar4 = (**(code **)(iStack_e0 + 0x10))(piVar2,uVar7);
  if (iVar4 < 0) {
    __vbaHresultCheckObj(iVar4,piVar2,&DAT_00404624,0x10);
  }
  __vbaFreeObj();
  return;
}



void __cdecl FUN_00406e00(uint param_1)

{
  int *piVar1;
  int iVar2;
  undefined4 uVar3;
  int *piVar4;
  undefined1 auStack_2e [18];
  undefined4 local_1c;
  void *pvStack_18;
  undefined1 *puStack_14;
  undefined1 *local_10;
  undefined *local_c;
  uint local_8;
  
  puStack_14 = &LAB_00401226;
  pvStack_18 = ExceptionList;
  local_10 = auStack_2e + -0xe;
  local_c = &DAT_00401210;
  local_8 = param_1 & 1;
  piVar4 = (int *)(param_1 & 0xfffffffe);
  ExceptionList = &pvStack_18;
  (**(code **)(*piVar4 + 4))(piVar4);
  local_1c = 0;
  iVar2 = (**(code **)(*piVar4 + 0x6f8))(piVar4);
  if (iVar2 < 0) {
    __vbaHresultCheckObj(iVar2,piVar4,&DAT_00404480,0x6f8);
  }
  if (DAT_00408538 == (int *)0x0) {
    __vbaNew2(&DAT_00404634,&DAT_00408538);
  }
  piVar1 = DAT_00408538;
  iVar2 = *DAT_00408538;
  uVar3 = __vbaObjSetAddref(&local_1c,piVar4);
  iVar2 = (**(code **)(iVar2 + 0x10))(piVar1,uVar3);
  if (iVar2 < 0) {
    __vbaHresultCheckObj(iVar2,piVar1,&DAT_00404624,0x10);
  }
  __vbaFreeObj();
  return;
}


